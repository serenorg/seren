# ABOUTME: Signs Windows PE binaries with a Sectigo OV certificate whose private key remains in Google Cloud HSM.
# ABOUTME: Deduplicates identical payloads, retries only incomplete signatures, and fails unless every new signature has the expected publisher and timestamp.
# Copied unchanged from serenorg/seren-desktop scripts/sign-windows-payload.ps1 at b97d514e. Keep the two copies in sync.

[CmdletBinding()]
param(
  # Public leaf certificate exported by setup-google-kms-signing.ps1. The
  # matching private key is non-exportable and addressed by -KmsKeyVersion.
  [string]$CertificateFile = "",
  # Fully qualified Google Cloud KMS CryptoKeyVersion resource.
  [string]$KmsKeyVersion = "",
  # SHA-1 certificate thumbprint used only to verify the resulting signature.
  [string]$ExpectedThumbprint = "",
  # Require even pre-signed inputs to carry Seren's current certificate. Tauri's
  # signCommand and the NSIS toolset use this for all first-party binaries.
  [switch]$RequireExpectedSigner,
  [string[]]$Root = @(),
  [string[]]$File = @(),
  [string]$ListFile = "",
  [int]$BatchSize = 50,
  [string]$SigningSource = "",
  [int]$MaxRetries = 3
)

$ErrorActionPreference = "Stop"

if (-not $CertificateFile) { $CertificateFile = $env:WINDOWS_SIGN_CERTIFICATE_FILE }
if (-not $KmsKeyVersion) { $KmsKeyVersion = $env:WINDOWS_KMS_KEY_VERSION }
if (-not $ExpectedThumbprint) { $ExpectedThumbprint = $env:WINDOWS_SIGN_EXPECTED_THUMBPRINT }

if (-not $CertificateFile -or -not (Test-Path -LiteralPath $CertificateFile)) {
  Write-Host "::error::The public Windows signing certificate is unavailable. Run setup-google-kms-signing.ps1 first."
  exit 1
}
if (-not $KmsKeyVersion) {
  Write-Host "::error::WINDOWS_KMS_KEY_VERSION is required."
  exit 1
}
if ($BatchSize -lt 1) {
  Write-Host "::error::BatchSize must be at least 1."
  exit 1
}
if ($MaxRetries -lt 1) {
  Write-Host "::error::MaxRetries must be at least 1."
  exit 1
}

$certificate = [System.Security.Cryptography.X509Certificates.X509Certificate2]::new($CertificateFile)
if (-not $ExpectedThumbprint) { $ExpectedThumbprint = $certificate.Thumbprint }
$expected = $ExpectedThumbprint.Replace(" ", "").ToUpperInvariant()
if (-not $expected) {
  Write-Host "::error::Could not resolve the expected Windows signing certificate thumbprint."
  exit 1
}

function Get-SignatureState {
  param([string]$Path)
  $signature = Get-AuthenticodeSignature -LiteralPath $Path
  $valid = $signature.Status -eq "Valid" -and $null -ne $signature.SignerCertificate
  $thumbprint = if ($valid) {
    ([string]$signature.SignerCertificate.Thumbprint).Replace(" ", "").ToUpperInvariant()
  } else {
    ""
  }
  [PSCustomObject]@{
    Valid = $valid
    ExpectedSigner = $valid -and $thumbprint -eq $expected
    Timestamped = $valid -and $null -ne $signature.TimeStamperCertificate
    Status = [string]$signature.Status
  }
}

function Test-ExpectedSignature {
  param([string]$Path)
  $state = Get-SignatureState -Path $Path
  return $state.ExpectedSigner -and $state.Timestamped
}

$signableExtensions = @(".exe", ".dll", ".node", ".pyd")
$collected = [System.Collections.Generic.List[string]]::new()
foreach ($candidate in $File) {
  if (-not (Test-Path -LiteralPath $candidate)) {
    Write-Host "::error::Signable file not found: $candidate"
    exit 1
  }
  $collected.Add((Resolve-Path -LiteralPath $candidate).Path)
}
foreach ($directory in $Root) {
  if (-not (Test-Path -LiteralPath $directory)) {
    Write-Host "Skipping missing signing root: $directory"
    continue
  }
  Get-ChildItem -LiteralPath $directory -Recurse -File -ErrorAction SilentlyContinue | ForEach-Object {
    if ($signableExtensions -contains $_.Extension.ToLowerInvariant()) {
      $collected.Add($_.FullName)
    }
  }
}
if ($ListFile) {
  if (-not (Test-Path -LiteralPath $ListFile)) {
    Write-Host "::error::Signing list not found: $ListFile"
    exit 1
  }
  Get-Content -LiteralPath $ListFile | ForEach-Object {
    $candidate = $_.Trim()
    if (-not $candidate) { return }
    if (-not (Test-Path -LiteralPath $candidate)) {
      Write-Host "::error::Listed signable not found: $candidate"
      exit 1
    }
    $collected.Add((Resolve-Path -LiteralPath $candidate).Path)
  }
}

$allTargets = @($collected | Sort-Object -Unique)
if ($allTargets.Count -eq 0) {
  Write-Host "::error::No signable files were discovered."
  exit 1
}

# Preserve valid upstream publisher signatures on third-party runtimes. Inputs
# to first-party signing call sites must instead match the active Seren cert and
# carry an RFC 3161 timestamp.
$preexistingTrusted = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
$targetsToSign = [System.Collections.Generic.List[string]]::new()
foreach ($target in $allTargets) {
  $state = Get-SignatureState -Path $target
  $acceptable = if ($RequireExpectedSigner) {
    $state.ExpectedSigner -and $state.Timestamped
  } else {
    $state.Valid
  }
  if ($acceptable) {
    [void]$preexistingTrusted.Add($target)
  } else {
    $targetsToSign.Add($target)
  }
}

if ($preexistingTrusted.Count -gt 0) {
  Write-Host "Keeping $($preexistingTrusted.Count) already-trusted signature(s)."
}
if ($targetsToSign.Count -eq 0) {
  Write-Host "All $($allTargets.Count) discovered file(s) already satisfy the signing policy."
  exit 0
}

# Sign one representative per distinct unsigned content hash, then copy the
# signed bytes to aliases. Authenticode binds to file content, not the path.
$hashGroups = @($targetsToSign | Group-Object -Property {
  (Get-FileHash -LiteralPath $_ -Algorithm SHA256).Hash
})
$representatives = @($hashGroups | ForEach-Object { $_.Group[0] })
$aliasCount = $targetsToSign.Count - $representatives.Count
if ($aliasCount -gt 0) {
  Write-Host "Deduplicated $($targetsToSign.Count) file(s) to $($representatives.Count) unique content hash(es)."
}

$signtool = Get-ChildItem "C:\Program Files (x86)\Windows Kits\10\bin" -Recurse -Filter "signtool.exe" -ErrorAction SilentlyContinue |
  Where-Object { $_.FullName -match "\\x64\\" } |
  Sort-Object FullName -Descending |
  Select-Object -First 1
if (-not $signtool) {
  Write-Host "::error::Could not locate an x64 signtool.exe under the Windows 10 SDK."
  exit 1
}

$sourceLabel = if ($SigningSource) { $SigningSource } else { "windows-payload" }
Write-Host "Signing $($representatives.Count) unique file(s) for '$sourceLabel' with Google Cloud KMS."
$timestampUrl = "http://timestamp.sectigo.com"

for ($index = 0; $index -lt $representatives.Count; $index += $BatchSize) {
  $end = [Math]::Min($index + $BatchSize - 1, $representatives.Count - 1)
  $batch = @($representatives[$index..$end])
  for ($attempt = 1; $attempt -le $MaxRetries; $attempt++) {
    # A failed batch may have signed only a prefix. Retry only files that still
    # lack the expected publisher and timestamp.
    $remaining = @($batch | Where-Object { -not (Test-ExpectedSignature -Path $_) })
    if ($remaining.Count -eq 0) { break }

    $arguments = @(
      "sign",
      "/fd", "sha256",
      "/tr", $timestampUrl,
      "/td", "sha256",
      "/f", $CertificateFile,
      "/csp", "Google Cloud KMS Provider",
      "/kc", $KmsKeyVersion
    ) + $remaining
    & $signtool.FullName @arguments
    $exitCode = $LASTEXITCODE
    $remainingAfterAttempt = @($remaining | Where-Object { -not (Test-ExpectedSignature -Path $_) })
    if ($remainingAfterAttempt.Count -eq 0) { break }
    if ($attempt -eq $MaxRetries) {
      Write-Host "::error::SignTool left $($remainingAfterAttempt.Count) file(s) incomplete after $MaxRetries attempt(s) (last exit $exitCode)."
      exit 1
    }
    Write-Host "SignTool attempt $attempt/$MaxRetries left $($remainingAfterAttempt.Count) file(s) incomplete; retrying after backoff."
    Start-Sleep -Seconds (5 * $attempt)
  }
}

foreach ($group in $hashGroups) {
  $representative = $group.Group[0]
  foreach ($alias in @($group.Group | Select-Object -Skip 1)) {
    # Git for Windows hardlinks identical binaries (busybox-style git-*.exe,
    # DLLs like libgcc_s_seh-1.dll shared across mingw64/bin and usr/bin), so an
    # alias can be the same physical file as the representative. SignTool signs
    # the shared inode, so that alias is already signed and copying it onto
    # itself throws "Cannot overwrite the item with itself". If signing instead
    # broke the link, the alias is a distinct unsigned file the copy must fill.
    # Skip only when the alias already carries the expected signature.
    if (Test-ExpectedSignature -Path $alias) { continue }
    Copy-Item -LiteralPath $representative -Destination $alias -Force
  }
}

$failures = [System.Collections.Generic.List[string]]::new()
foreach ($target in $allTargets) {
  if ($preexistingTrusted.Contains($target)) {
    if (-not (Get-SignatureState -Path $target).Valid) {
      $failures.Add("$target : pre-existing signature no longer validates")
    }
    continue
  }
  $state = Get-SignatureState -Path $target
  if (-not $state.ExpectedSigner -or -not $state.Timestamped) {
    $failures.Add("$target : expected publisher or RFC 3161 timestamp missing ($($state.Status))")
  }
}
if ($failures.Count -gt 0) {
  Write-Host "::error::$($failures.Count) file(s) failed the final Authenticode policy:"
  $failures | ForEach-Object { Write-Host "    $_" }
  exit 1
}

Write-Host "All $($allTargets.Count) file(s) satisfy the Authenticode policy ($($representatives.Count) KMS operation(s), $aliasCount alias(es) reused)."
exit 0
