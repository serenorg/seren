# Releasing

Work lands on `develop`. Releases are published from `main`. Maintainers may also commit directly to `main`, so a release always brings `main` into `develop` first.

## 1. Bring `main` into `develop`

Merge with a merge commit:

```sh
git fetch origin
git switch develop
git merge --ff-only origin/develop
git merge --no-ff origin/main
```

Never rebase `develop` or `main`, and never force-push either. A rebase rewrites commits that are already merged, and a force push drops commits a maintainer made directly on `main`.

## 2. Choose the version

Release a minor version (`0.X.0`) by default. Cut a patch release (`0.X.Y`) only for an urgent fix that can't wait for the next minor release.

## 3. Make one version bump commit

Name it `chore(release): bump version to X.Y.Z`. It updates the version in `Cargo.toml`, `Cargo.lock`, `README.md` and `sdk/README.md`, and adds the release's section to the top of `CHANGELOG.md`. Change `CHANGELOG.md` only in this commit.

## 4. Move `main` up to the bump commit

Push the bump commit to `develop`, then move `main` to it. Because `develop` already holds `main`, this is a fast-forward:

```sh
git push origin develop
git push origin develop:main
```

## 5. Tag the release

Tag the bump commit with an annotated tag and push the tag. The tag starts the Release workflow, which publishes the binaries:

```sh
git tag -a vX.Y.Z -m "vX.Y.Z"
git push origin vX.Y.Z
```

Use an annotated tag (`git tag -a`), never a lightweight one.
