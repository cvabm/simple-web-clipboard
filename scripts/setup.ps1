$ErrorActionPreference = 'Stop'

$projectDir = Split-Path -Parent $PSScriptRoot
$generator = Join-Path $projectDir 'tools\generate-env.php'
$envFile = Join-Path $projectDir '.env'
$securePassword = Read-Host 'Set an access password (at least 8 characters)' -AsSecureString
$credential = New-Object System.Management.Automation.PSCredential('clipboard', $securePassword)
$plainPassword = $credential.GetNetworkCredential().Password

try {
    $generated = $plainPassword | docker run --rm -i `
        -v "${generator}:/generate-env.php:ro" `
        php:8.4-cli-alpine php /generate-env.php
    if ($LASTEXITCODE -ne 0) {
        throw 'Could not generate .env'
    }
    $utf8WithoutBom = New-Object System.Text.UTF8Encoding($false)
    [System.IO.File]::WriteAllText($envFile, (($generated -join "`n") + "`n"), $utf8WithoutBom)
    Write-Host "Created $envFile"
}
finally {
    $plainPassword = $null
    $credential = $null
    $securePassword.Dispose()
}
