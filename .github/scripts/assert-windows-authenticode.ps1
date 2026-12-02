# ABOUTME: Verifies Authenticode coverage without exposing certificate metadata in CI logs.
# ABOUTME: Can enforce the current Seren publisher and RFC 3161 timestamp or accept any valid upstream publisher.
# Copied unchanged from serenorg/seren-desktop scripts/assert-windows-authenticode.ps1 at b97d514e. Keep the two copies in sync.

[CmdletBinding()]
param(
  [string[]]$File = @(),
  [string[]]$Root = @(),
  [string]$ListFile = "",
  [string]$ExpectedThumbprint = "",
  [switch]$RequireExpectedSigner,
  [switch]$RequireTimestamp
)

$ErrorActionPreference = "Stop"
if (-not $ExpectedThumbprint) { $ExpectedThumbprint = $env:WINDOWS_SIGN_EXPECTED_THUMBPRINT }
if ($RequireExpectedSigner -and -not $ExpectedThumbprint) {
  throw "WINDOWS_SIGN_EXPECTED_THUMBPRINT is required for expected-publisher verification."
}
$expected = if ($ExpectedThumbprint) { $ExpectedThumbprint.Replace(" ", "").ToUpperInvariant() } else { "" }
$extensions = @(".exe", ".dll", ".node", ".pyd")
$targets = [System.Collections.Generic.List[string]]::new()

foreach ($candidate in $File) {
  if (-not (Test-Path -LiteralPath $candidate)) { throw "Verification target not found: $candidate" }
  $targets.Add((Resolve-Path -LiteralPath $candidate).Path)
}
foreach ($directory in $Root) {
  if (-not (Test-Path -LiteralPath $directory)) { throw "Verification root not found: $directory" }
  Get-ChildItem -LiteralPath $directory -Recurse -File | ForEach-Object {
    if ($extensions -contains $_.Extension.ToLowerInvariant()) { $targets.Add($_.FullName) }
  }
}
if ($ListFile) {
  if (-not (Test-Path -LiteralPath $ListFile)) { throw "Verification list not found: $ListFile" }
  Get-Content -LiteralPath $ListFile | ForEach-Object {
    $candidate = $_.Trim()
    if (-not $candidate) { return }
    if (-not (Test-Path -LiteralPath $candidate)) { throw "Listed verification target not found: $candidate" }
    $targets.Add((Resolve-Path -LiteralPath $candidate).Path)
  }
}

$targets = @($targets | Sort-Object -Unique)
if ($targets.Count -eq 0) { throw "No Authenticode verification targets were discovered." }

$failures = [System.Collections.Generic.List[string]]::new()
foreach ($target in $targets) {
  $signature = Get-AuthenticodeSignature -LiteralPath $target
  if ($signature.Status -ne "Valid" -or -not $signature.SignerCertificate) {
    $failures.Add("$target : $($signature.Status)")
    continue
  }
  if ($RequireExpectedSigner) {
    $actual = ([string]$signature.SignerCertificate.Thumbprint).Replace(" ", "").ToUpperInvariant()
    if ($actual -ne $expected) {
      $failures.Add("$target : unexpected publisher")
      continue
    }
  }
  if ($RequireTimestamp -and -not $signature.TimeStamperCertificate) {
    $failures.Add("$target : RFC 3161 timestamp missing")
  }
}

if ($failures.Count -gt 0) {
  Write-Host "::error::$($failures.Count) Authenticode verification failure(s):"
  $failures | ForEach-Object { Write-Host "    $_" }
  exit 1
}

Write-Host "Authenticode policy verified for $($targets.Count) file(s)."
exit 0
