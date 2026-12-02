# ABOUTME: Installs and verifies Google's pinned Cloud KMS CNG provider, materializes the public Sectigo certificate chain, and runs a real signing canary.
# ABOUTME: Shared by release and manual preflight workflows; the non-exportable private key is accessed only through Workload Identity Federation.
# Copied unchanged from serenorg/seren-desktop scripts/setup-google-kms-signing.ps1 at b97d514e. Keep the two copies in sync.

[CmdletBinding()]
param(
  [string]$CertificateBundleBase64 = "",
  [string]$KmsKeyVersion = "",
  [string]$CertificateFile = "",
  [switch]$SkipCanary,
  [string]$ProviderArchiveUrl = "https://github.com/GoogleCloudPlatform/kms-integrations/releases/download/cng-v1.4/kmscng-1.4-windows-amd64.zip",
  [string]$ProviderArchiveSha256 = "3C3570E4C7FF6E5CE21874B9CD595227E9E8BBE8183023F8121124C0E80738A3"
)

$ErrorActionPreference = "Stop"

if (-not $CertificateBundleBase64) { $CertificateBundleBase64 = $env:WINDOWS_CODE_SIGNING_CERTIFICATE_BASE64 }
if (-not $KmsKeyVersion) { $KmsKeyVersion = $env:WINDOWS_KMS_KEY_VERSION }
if (-not $CertificateFile) { $CertificateFile = Join-Path $env:RUNNER_TEMP "seren-code-signing.cer" }
if (-not $CertificateBundleBase64) {
  Write-Host "::error::WINDOWS_CODE_SIGNING_CERTIFICATE_BASE64 is required."
  exit 1
}
if (-not $KmsKeyVersion) {
  Write-Host "::error::WINDOWS_KMS_KEY_VERSION is required."
  exit 1
}

$resourcePattern = '^projects/(?<project>[^/]+)/locations/(?<location>[^/]+)/keyRings/(?<keyring>[^/]+)/cryptoKeys/(?<key>[^/]+)/cryptoKeyVersions/(?<version>[^/]+)$'
if ($KmsKeyVersion -notmatch $resourcePattern) {
  Write-Host "::error::WINDOWS_KMS_KEY_VERSION must be a fully qualified CryptoKeyVersion resource."
  exit 1
}
$resource = @{
  Project = $Matches.project
  Location = $Matches.location
  KeyRing = $Matches.keyring
  Key = $Matches.key
  Version = $Matches.version
}

$archive = Join-Path $env:RUNNER_TEMP "kmscng-provider.zip"
$providerDirectory = Join-Path $env:RUNNER_TEMP "kmscng-provider"
Invoke-WebRequest -Uri $ProviderArchiveUrl -OutFile $archive
$actualArchiveHash = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToUpperInvariant()
if ($actualArchiveHash -ne $ProviderArchiveSha256.ToUpperInvariant()) {
  Write-Host "::error::Google Cloud KMS CNG provider archive failed SHA-256 verification."
  exit 1
}
if (Test-Path -LiteralPath $providerDirectory) {
  Remove-Item -LiteralPath $providerDirectory -Recurse -Force
}
Expand-Archive -LiteralPath $archive -DestinationPath $providerDirectory
$installer = Get-ChildItem -LiteralPath $providerDirectory -Recurse -Filter "kmscng.msi" -File | Select-Object -First 1
if (-not $installer) {
  Write-Host "::error::The verified provider archive did not contain kmscng.msi."
  exit 1
}

$providerListing = (& certutil.exe -csplist 2>&1 | Out-String)
if ($providerListing -notmatch [regex]::Escape("Google Cloud KMS Provider")) {
  $installerArguments = "/i `"$($installer.FullName)`" /qn /norestart"
  $installerProcess = Start-Process msiexec.exe -ArgumentList $installerArguments -Wait -PassThru
  if ($installerProcess.ExitCode -ne 0) {
    Write-Host "::error::Google Cloud KMS CNG provider installation failed with exit code $($installerProcess.ExitCode)."
    exit 1
  }
  $providerListing = (& certutil.exe -csplist 2>&1 | Out-String)
}
if ($providerListing -notmatch [regex]::Escape("Google Cloud KMS Provider")) {
  Write-Host "::error::Google Cloud KMS Provider is not registered after installation."
  exit 1
}

# The provider's gRPC stack keeps its bundled root set. Do not pin
# GRPC_DEFAULT_SSL_ROOTS_FILE_PATH to Google's own CA bundle: the Workload
# Identity (external_account) flow fetches the GitHub OIDC token from
# *.actions.githubusercontent.com over the same roots, and that endpoint
# chains to ISRG Root X1, which Google's bundle does not carry — the handshake
# failed and signtool crashed before any KMS call (#4095).

try {
  $bundleBytes = [Convert]::FromBase64String(($CertificateBundleBase64 -replace '\s', ''))
} catch {
  Write-Host "::error::The Windows certificate bundle is not valid base64."
  exit 1
}
$certificates = [System.Security.Cryptography.X509Certificates.X509Certificate2Collection]::new()
$certificates.Import($bundleBytes)
if ($certificates.Count -lt 2) {
  Write-Host "::error::The Windows certificate bundle must include the leaf and issuing chain."
  exit 1
}

$codeSigningOid = "1.3.6.1.5.5.7.3.3"
$leafCandidates = @($certificates | Where-Object {
  $isCa = $false
  $hasCodeSigningEku = $false
  foreach ($extension in $_.Extensions) {
    if ($extension -is [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]) {
      $isCa = $extension.CertificateAuthority
    }
    if ($extension -is [System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]) {
      $hasCodeSigningEku = $null -ne ($extension.EnhancedKeyUsages | Where-Object { $_.Value -eq $codeSigningOid } | Select-Object -First 1)
    }
  }
  -not $isCa -and $hasCodeSigningEku
})
if ($leafCandidates.Count -ne 1) {
  Write-Host "::error::Expected exactly one non-CA code-signing certificate in the bundle."
  exit 1
}
$leaf = $leafCandidates[0]
if ($leaf.NotBefore.ToUniversalTime() -gt [DateTime]::UtcNow -or $leaf.NotAfter.ToUniversalTime() -lt [DateTime]::UtcNow) {
  Write-Host "::error::The configured Windows code-signing certificate is not currently valid."
  exit 1
}
[IO.File]::WriteAllBytes($CertificateFile, $leaf.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Cert))

# Install only public issuers. SignTool embeds the intermediate chain while the
# root is used for local validation on the ephemeral runner.
foreach ($issuer in @($certificates | Where-Object { $_.Thumbprint -ne $leaf.Thumbprint })) {
  $isCa = $false
  foreach ($extension in $issuer.Extensions) {
    if ($extension -is [System.Security.Cryptography.X509Certificates.X509BasicConstraintsExtension]) {
      $isCa = $extension.CertificateAuthority
    }
  }
  if (-not $isCa) { continue }
  $storeName = if ($issuer.Subject -eq $issuer.Issuer) { "Root" } else { "CA" }
  $store = [System.Security.Cryptography.X509Certificates.X509Store]::new($storeName, "CurrentUser")
  try {
    $store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
    $store.Add($issuer)
  } finally {
    $store.Close()
  }
}

if (-not (Get-Command gcloud -ErrorAction SilentlyContinue)) {
  Write-Host "::error::gcloud is required to verify that the certificate matches the KMS key."
  exit 1
}
$kmsMetadataJson = & gcloud kms keys versions describe $resource.Version `
  --project=$($resource.Project) `
  --location=$($resource.Location) `
  --keyring=$($resource.KeyRing) `
  --key=$($resource.Key) `
  --format=json `
  --quiet
if ($LASTEXITCODE -ne 0) {
  Write-Host "::error::Could not describe the configured KMS key version through federated credentials."
  exit 1
}
$kmsMetadata = $kmsMetadataJson | ConvertFrom-Json
if (
  $kmsMetadata.state -ne "ENABLED" -or
  $kmsMetadata.algorithm -ne "RSA_SIGN_PKCS1_3072_SHA256" -or
  $kmsMetadata.protectionLevel -ne "HSM"
) {
  Write-Host "::error::The KMS key version must be enabled RSA-3072/SHA-256 and HSM protected."
  exit 1
}
$kmsPublicKeyFile = Join-Path $env:RUNNER_TEMP "kms-public-key.pem"
& gcloud kms keys versions get-public-key $resource.Version `
  --project=$($resource.Project) `
  --location=$($resource.Location) `
  --keyring=$($resource.KeyRing) `
  --key=$($resource.Key) `
  --public-key-format=pem `
  --output-file=$kmsPublicKeyFile `
  --quiet | Out-Null
if ($LASTEXITCODE -ne 0 -or -not (Test-Path -LiteralPath $kmsPublicKeyFile)) {
  Write-Host "::error::Could not read the configured KMS public key through federated credentials."
  exit 1
}

$kmsRsa = [System.Security.Cryptography.RSA]::Create()
try {
  $kmsRsa.ImportFromPem((Get-Content -LiteralPath $kmsPublicKeyFile -Raw))
  $kmsSpki = $kmsRsa.ExportSubjectPublicKeyInfo()
} finally {
  $kmsRsa.Dispose()
}
$leafRsa = [System.Security.Cryptography.X509Certificates.RSACertificateExtensions]::GetRSAPublicKey($leaf)
try {
  $leafSpki = $leafRsa.ExportSubjectPublicKeyInfo()
} finally {
  $leafRsa.Dispose()
}
$sha256 = [System.Security.Cryptography.SHA256]::Create()
try {
  $kmsHash = [Convert]::ToHexString($sha256.ComputeHash($kmsSpki))
  $leafHash = [Convert]::ToHexString($sha256.ComputeHash($leafSpki))
} finally {
  $sha256.Dispose()
}
if ($kmsHash -ne $leafHash) {
  Write-Host "::error::The Sectigo certificate does not match the configured Google Cloud HSM key version."
  exit 1
}

$expectedThumbprint = $leaf.Thumbprint.Replace(" ", "").ToUpperInvariant()
$env:WINDOWS_SIGN_CERTIFICATE_FILE = $CertificateFile
$env:WINDOWS_SIGN_EXPECTED_THUMBPRINT = $expectedThumbprint
if ($env:GITHUB_ENV) {
  "WINDOWS_SIGN_CERTIFICATE_FILE=$CertificateFile" | Add-Content -LiteralPath $env:GITHUB_ENV
  "WINDOWS_SIGN_EXPECTED_THUMBPRINT=$expectedThumbprint" | Add-Content -LiteralPath $env:GITHUB_ENV
}

if (-not $SkipCanary) {
  # A class library is a real PE that signtool signs exactly like the app's
  # own DLLs; PowerShell 7 only supports `-OutputType Library` (Console and
  # Windows application outputs are Windows PowerShell 5.1 only, #4093).
  $canary = Join-Path $env:RUNNER_TEMP "seren-kms-signing-canary.dll"
  Add-Type -TypeDefinition @'
public static class SerenKmsSigningCanary {
  public static string Name() { return "canary"; }
}
'@ -OutputAssembly $canary -OutputType Library
  & (Join-Path $PSScriptRoot "sign-windows-payload.ps1") `
    -File $canary `
    -CertificateFile $CertificateFile `
    -KmsKeyVersion $KmsKeyVersion `
    -ExpectedThumbprint $expectedThumbprint `
    -RequireExpectedSigner `
    -SigningSource "kms-canary"
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
  Remove-Item -LiteralPath $canary -Force
}

Write-Host "Google Cloud KMS Windows signing setup and certificate-key verification passed."
exit 0
