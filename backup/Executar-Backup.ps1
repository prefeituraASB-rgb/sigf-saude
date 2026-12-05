$ErrorActionPreference = 'Stop'
$base = Join-Path $env:USERPROFILE 'SIGF-Backup'
$env:SIGF_DUMP_CONFIG = Join-Path $base 'dump.yml'
$secure = Get-Content (Join-Path $base 'key.dpapi') | ConvertTo-SecureString
$env:SIGF_BACKUP_KEY = [System.Net.NetworkCredential]::new('', $secure).Password
try {
  & node (Join-Path $PSScriptRoot 'backup.mjs')
  if ($LASTEXITCODE -ne 0) { throw 'Backup falhou' }
} finally { Remove-Item Env:SIGF_BACKUP_KEY -ErrorAction SilentlyContinue }
