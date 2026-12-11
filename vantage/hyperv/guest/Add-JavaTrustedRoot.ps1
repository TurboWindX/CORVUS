<#
In the VM, as administrator. Adds ONE root certificate that Windows already trusts to the
trust store of the Java runtime, so that a vendor component signed under it verifies.

Why (measured 2026-12-04): the Check Point Mobile Access Portal Agent downloads its compliance
scanner (ics64.jar) and checks the signature with Java's list of trusted issuers. The file is
signed by Check Point under "DigiCert Assured ID Root CA" (2006). Eclipse Temurin builds its list
from Mozilla's, which no longer has that root; Windows still has it. Result in the portal:
"Mobile Access Portal Agent internal error (code 50)"; in cshell.elg: "Path does not chain with
any of the trust anchors".

  .\Add-JavaTrustedRoot.ps1            add (keeps a copy of the store next to it, once)
  .\Add-JavaTrustedRoot.ps1 -Remove    take it out again

After either: close the agent (it is the javaw.exe process) and start it again from the Start menu.
#>
[CmdletBinding()]
param(
    [string]$Thumbprint = "0563B8630D62D75ABBC8AB1E4BDFB5A899B24D43",
    [string]$Alias = "th-digicert-assured-id-root-ca",
    [switch]$Remove
)
$ErrorActionPreference = "Stop"
$javaHome = [Environment]::GetEnvironmentVariable("JAVA_HOME", "Machine")
$store = Join-Path $javaHome "lib\security\cacerts"
$keytool = Join-Path $javaHome "bin\keytool.exe"
if (-not (Test-Path $store)) { throw "Java trust store not found: $store" }
# "changeit" is the published default of every Java trust store; it protects nothing and is not a secret
$common = @("-keystore", $store, "-storepass", "changeit")

if ($Remove) {
    & $keytool -delete -alias $Alias @common
    "removed '$Alias' (exit $LASTEXITCODE)"
    return
}
$root = Get-ChildItem Cert:\LocalMachine\Root, Cert:\LocalMachine\AuthRoot | Where-Object Thumbprint -eq $Thumbprint | Select-Object -First 1
if (-not $root) { throw "Windows does not trust a root with thumbprint $Thumbprint. Nothing changed." }
if ($root.Subject -ne $root.Issuer) { throw "That certificate is not a root. Nothing changed." }
"adding: $($root.Subject)  (valid to $($root.NotAfter.ToString('yyyy-MM-dd')))"
if (-not (Test-Path "$store.before-th")) { Copy-Item $store "$store.before-th" }
$file = Join-Path $env:TEMP "th-root.cer"
[IO.File]::WriteAllBytes($file, $root.Export("Cert"))
& $keytool -importcert -noprompt -trustcacerts -alias $Alias -file $file @common
Remove-Item $file
$listed = & $keytool -list -alias $Alias @common 2>&1 | ForEach-Object { "$_" }
"in the Java trust store now: " + [bool]($listed -match "trustedCertEntry")
