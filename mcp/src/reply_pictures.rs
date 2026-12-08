//! Uncredentialed, bounded fetching for inline Employee reply pictures.
use std::time::Duration;

use base64::{Engine, engine::general_purpose::STANDARD};
use reqwest::{Client, Url};
use rmcp::model::ContentBlock;

const DEFAULT_HOSTS: &str = "assets.tcgdex.net,fe29938c-a409-4412-b522-2e159cefb349.imgix.net,ringana-media-library.imgix.net,e92f26cf-8ec2-4506-81b6-9702f9d306d5.imgix.net";

#[derive(Clone)]
pub(crate) struct ReplyPictures {
    hosts: Vec<String>,
    max_bytes: usize,
    max_count: usize,
    timeout: Duration,
    client: Client,
    #[cfg(test)]
    site: Option<Url>,
}

impl ReplyPictures {
    pub(crate) fn from_env() -> Self {
        fn limit(name: &str, default: usize) -> usize {
            std::env::var(name)
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(default)
        }
        Self {
            hosts: std::env::var("SEREN_MCP_REPLY_PICTURE_HOSTS")
                .unwrap_or_else(|_| DEFAULT_HOSTS.into())
                .split(',')
                .map(|h| h.trim().to_ascii_lowercase())
                .filter(|h| !h.is_empty())
                .collect(),
            max_bytes: limit("SEREN_MCP_REPLY_PICTURE_MAX_BYTES", 1_000_000),
            max_count: limit("SEREN_MCP_REPLY_PICTURE_MAX_COUNT", 20),
            timeout: Duration::from_millis(
                limit("SEREN_MCP_REPLY_PICTURE_TIMEOUT_MS", 5_000) as u64
            ),
            // No Core client, authorization, cookie store, proxy credentials or automatic redirects.
            client: Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .expect("picture HTTP client"),
            #[cfg(test)]
            site: None,
        }
    }

    fn approved(&self, address: &str) -> Option<Url> {
        let url = Url::parse(address).ok()?;
        // Url normalizes an explicit :443 away; inspect the original authority too.
        let authority = address.split_once("://")?.1.split(['/', '?', '#']).next()?;
        (url.scheme() == "https"
            && !authority.is_empty()
            && !authority.contains([':', '@', '\\'])
            && url.username().is_empty()
            && url.password().is_none()
            && url
                .host_str()
                .is_some_and(|h| self.hosts.iter().any(|allowed| allowed == h)))
        .then_some(url)
    }

    pub(crate) async fn attach(&self, content: &mut Vec<ContentBlock>) {
        let Some(text) = content
            .first()
            .and_then(ContentBlock::as_text)
            .map(|t| t.text.clone())
        else {
            return;
        };
        let mut failed = 0;
        for (index, address) in picture_addresses(&text).into_iter().enumerate() {
            let mut bytes_read = 0;
            let mut status = None;
            let host = Url::parse(&address)
                .ok()
                .and_then(|u| u.host_str().map(str::to_owned))
                .unwrap_or_default();
            let result = if index >= self.max_count {
                Err("count_limit")
            } else {
                match tokio::time::timeout(
                    self.timeout,
                    self.fetch(&address, &mut bytes_read, &mut status),
                )
                .await
                {
                    Ok(result) => result,
                    Err(_) => Err("timeout_limit"),
                }
            };
            match result {
                Ok(image) => {
                    tracing::info!(host, status, bytes_read, "reply picture loaded");
                    content.push(image);
                }
                Err(cause) => {
                    failed += 1;
                    // Never log URLs or reqwest error Display: either can contain signed queries.
                    tracing::warn!(
                        host,
                        status,
                        bytes_read,
                        cause,
                        max_bytes = self.max_bytes,
                        max_count = self.max_count,
                        timeout_ms = self.timeout.as_millis() as u64,
                        "reply picture could not be loaded"
                    );
                }
            }
        }
        if failed > 0 {
            content[0] = ContentBlock::text(format!(
                "{text}\n\n{failed} {} could not be loaded.",
                if failed == 1 { "picture" } else { "pictures" }
            ));
        }
    }

    async fn fetch(
        &self,
        address: &str,
        bytes_read: &mut usize,
        status: &mut Option<u16>,
    ) -> Result<ContentBlock, &'static str> {
        let mut url = self.approved(address).ok_or("address_policy")?;
        for redirects in 0..=5 {
            #[allow(unused_mut)]
            let mut target = url.clone();
            #[cfg(test)]
            if let Some(site) = &self.site {
                target = site.join(url.path()).map_err(|_| "test_site")?;
            }
            let mut response = self
                .client
                .get(target)
                .send()
                .await
                .map_err(|_| "request_error")?;
            *status = Some(response.status().as_u16());
            if response.status().is_redirection() {
                if redirects == 5 {
                    return Err("redirect_limit");
                }
                let location = response
                    .headers()
                    .get(reqwest::header::LOCATION)
                    .and_then(|h| h.to_str().ok())
                    .ok_or("redirect_location")?;
                // Check explicit authorities before URL normalization removes default ports.
                if location.contains("://") && self.approved(location).is_none() {
                    return Err("redirect_policy");
                }
                let next = url.join(location).map_err(|_| "redirect_location")?;
                if location.starts_with("//")
                    && self.approved(&format!("https:{location}")).is_none()
                {
                    return Err("redirect_policy");
                }
                url = self.approved(next.as_str()).ok_or("redirect_policy")?;
                continue;
            }
            if !response.status().is_success() {
                return Err("http_status");
            }
            let mime = response
                .headers()
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|h| h.to_str().ok())
                .unwrap_or("")
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .to_ascii_lowercase();
            if !matches!(
                mime.as_str(),
                "image/png"
                    | "image/jpeg"
                    | "image/webp"
                    | "image/gif"
                    | "image/avif"
                    | "image/bmp"
                    | "image/tiff"
                    | "image/x-icon"
            ) {
                return Err("media_type");
            }
            if response
                .content_length()
                .is_some_and(|length| length > self.max_bytes as u64)
            {
                return Err("bytes_limit");
            }
            let mut data = Vec::new();
            while let Some(chunk) = response.chunk().await.map_err(|_| "body_error")? {
                *bytes_read = bytes_read.saturating_add(chunk.len());
                if *bytes_read > self.max_bytes {
                    return Err("bytes_limit");
                }
                data.extend_from_slice(&chunk);
            }
            return Ok(ContentBlock::image(STANDARD.encode(data), mime));
        }
        Err("redirect_limit")
    }
}

/// Use Markdown parsing so code examples and escaped image markers make no requests.
fn picture_addresses(text: &str) -> Vec<String> {
    pulldown_cmark::Parser::new(text)
        .filter_map(|event| match event {
            pulldown_cmark::Event::Start(pulldown_cmark::Tag::Image { dest_url, .. }) => {
                Some(dest_url.into_string())
            }
            _ => None,
        })
        .collect()
}

#[cfg(test)]
impl ReplyPictures {
    pub(crate) fn test_site(site: &str) -> Self {
        Self {
            hosts: vec!["pictures.test".into()],
            site: Some(Url::parse(site).unwrap()),
            ..Self::from_env()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{method, path},
    };

    fn result(content: &[ContentBlock]) -> serde_json::Value {
        serde_json::to_value(content).unwrap()
    }

    #[test]
    fn picture_url_policy_and_markdown_destinations() {
        let pictures = ReplyPictures::test_site("http://127.0.0.1");
        assert!(
            pictures
                .approved("https://pictures.test/a?signature=secret")
                .is_some()
        );
        for address in [
            "http://pictures.test/a",
            "https://elsewhere.test/a",
            "https://user@pictures.test/a",
            "https://user:secret@pictures.test/a",
            "https://pictures.test:443/a",
            "https:///pictures.test:443/a",
            "https://pictures.test:8443/a",
            "https://pictures.test\\@elsewhere.test/a",
            "https://pictures.test.evil/a",
        ] {
            assert!(pictures.approved(address).is_none(), "{address}");
        }
        assert_eq!(
            picture_addresses(
                "![one](https://pictures.test/a(b).png) ![two](<https://pictures.test/b> \"title\") ![three](https://pictures.test/c 'title')"
            ),
            vec![
                "https://pictures.test/a(b).png",
                "https://pictures.test/b",
                "https://pictures.test/c"
            ]
        );
    }

    #[test]
    fn markdown_examples_and_escaped_images_are_not_fetched() {
        assert!(picture_addresses("`![code](https://pictures.test/code)`\n\n```\n![fenced](https://pictures.test/fenced)\n```\n\n\\![escaped](https://pictures.test/escaped)").is_empty());
        assert_eq!(
            picture_addresses("![label & name](https://pictures.test/a?x=1&amp;y=2)"),
            vec!["https://pictures.test/a?x=1&y=2"]
        );
    }

    #[tokio::test]
    async fn pictures_are_ordered_and_uncredentialed() {
        let site = MockServer::start().await;
        for (name, bytes, mime) in [
            ("one", b"first".as_slice(), "image/png"),
            ("two", b"second".as_slice(), "image/webp"),
        ] {
            Mock::given(method("GET"))
                .and(path(format!("/{name}")))
                .respond_with(ResponseTemplate::new(200).set_body_raw(bytes, mime))
                .expect(1)
                .mount(&site)
                .await;
        }
        let text = "Advice ![one](https://pictures.test/one) ![two](https://pictures.test/two)";
        let mut content = vec![ContentBlock::text(text)];
        ReplyPictures::test_site(&site.uri())
            .attach(&mut content)
            .await;
        let value = result(&content);
        assert_eq!(value[0]["text"], text);
        assert_eq!(
            value[1],
            serde_json::json!({"type":"image", "data":STANDARD.encode(b"first"), "mimeType":"image/png"})
        );
        assert_eq!(value[2]["data"], STANDARD.encode(b"second"));
        assert_eq!(value[2]["mimeType"], "image/webp");
        for request in site.received_requests().await.unwrap() {
            for header in ["authorization", "cookie", "proxy-authorization"] {
                assert!(!request.headers.contains_key(header));
            }
        }
    }

    #[tokio::test]
    async fn unapproved_addresses_are_never_requested() {
        let site = MockServer::start().await;
        let text = "![bad](https://elsewhere.test/no?secret=signature)";
        let mut content = vec![ContentBlock::text(text)];
        ReplyPictures::test_site(&site.uri())
            .attach(&mut content)
            .await;
        assert!(site.received_requests().await.unwrap().is_empty());
        assert_eq!(
            result(&content)[0]["text"],
            format!("{text}\n\n1 picture could not be loaded.")
        );
        assert_eq!(content.len(), 1);
    }

    #[tokio::test]
    async fn redirect_policy_and_fetch_failures_keep_other_pictures() {
        let site = MockServer::start().await;
        for (name, response) in [
            (
                "redirect",
                ResponseTemplate::new(302).insert_header(
                    "Location",
                    "https://off-list.test/forbidden?secret=signature",
                ),
            ),
            (
                "port",
                ResponseTemplate::new(302)
                    .insert_header("Location", "https://pictures.test:443/forbidden"),
            ),
            (
                "large",
                ResponseTemplate::new(200).set_body_raw(vec![0; 11], "image/png"),
            ),
            (
                "type",
                ResponseTemplate::new(200).set_body_raw("text", "text/plain"),
            ),
            (
                "slow",
                ResponseTemplate::new(200)
                    .set_body_raw("slow", "image/png")
                    .set_delay(Duration::from_secs(2)),
            ),
            ("status", ResponseTemplate::new(403)),
            (
                "ok",
                ResponseTemplate::new(200).set_body_raw("ok", "image/jpeg"),
            ),
            (
                "allowed",
                ResponseTemplate::new(302).insert_header("Location", "/ok"),
            ),
        ] {
            Mock::given(path(format!("/{name}")))
                .respond_with(response)
                .mount(&site)
                .await;
        }
        let mut pictures = ReplyPictures::test_site(&site.uri());
        pictures.max_bytes = 10;
        pictures.timeout = Duration::from_millis(500);
        let text = [
            "redirect", "port", "large", "type", "slow", "status", "allowed",
        ]
        .map(|name| format!("![{name}](https://pictures.test/{name})"))
        .join(" ");
        let mut content = vec![ContentBlock::text(&text)];
        pictures.attach(&mut content).await;
        assert_eq!(
            result(&content)[0]["text"],
            format!("{text}\n\n6 pictures could not be loaded.")
        );
        assert_eq!(content.len(), 2);
        assert_eq!(result(&content)[1]["data"], STANDARD.encode(b"ok"));
        assert!(
            site.received_requests()
                .await
                .unwrap()
                .iter()
                .all(|r| r.url.path() != "/forbidden")
        );
    }

    #[tokio::test]
    async fn streamed_picture_cannot_exceed_byte_limit_without_content_length() {
        use axum::{
            body::{Body, Bytes},
            http::Response,
            routing::get,
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let app = axum::Router::new().route(
            "/stream",
            get(|| async {
                let chunks = futures::stream::iter([
                    Ok::<_, std::convert::Infallible>(Bytes::from_static(b"123456")),
                    Ok(Bytes::from_static(b"789012")),
                ]);
                Response::builder()
                    .header("content-type", "image/png")
                    .body(Body::from_stream(chunks))
                    .unwrap()
            }),
        );
        let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let mut pictures = ReplyPictures::test_site(&format!("http://{address}"));
        pictures.max_bytes = 10;
        let mut bytes = 0;
        let mut status = None;
        let result = pictures
            .fetch("https://pictures.test/stream", &mut bytes, &mut status)
            .await;
        task.abort();
        let _ = task.await;
        assert_eq!(result.unwrap_err(), "bytes_limit");
        assert_eq!(status, Some(200));
        assert!(bytes > 10);
    }

    #[tokio::test]
    async fn count_limit_skips_requests_and_preserves_text() {
        let site = MockServer::start().await;
        Mock::given(path("/one"))
            .respond_with(ResponseTemplate::new(200).set_body_raw("one", "image/png"))
            .expect(1)
            .mount(&site)
            .await;
        let mut pictures = ReplyPictures::test_site(&site.uri());
        pictures.max_count = 1;
        let text = "![one](https://pictures.test/one) ![two](https://pictures.test/two)";
        let mut content = vec![ContentBlock::text(text)];
        pictures.attach(&mut content).await;
        assert_eq!(content.len(), 2);
        assert_eq!(
            result(&content)[0]["text"],
            format!("{text}\n\n1 picture could not be loaded.")
        );
        assert_eq!(site.received_requests().await.unwrap().len(), 1);
    }
}
