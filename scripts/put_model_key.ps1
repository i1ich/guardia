# Stores a model provider's API key in SSM. Asks with hidden input, so the key
# stays out of the shell history. Usage: .\scripts\put_model_key.ps1 stepfun
param([Parameter(Mandatory)][ValidateSet('stepfun', 'openrouter')][string]$Provider)

$secure = Read-Host "$Provider API key" -AsSecureString
$key = [Net.NetworkCredential]::new('', $secure).Password.Trim()
if (-not $key) { Write-Error 'No key entered, nothing written.'; exit 1 }

aws ssm put-parameter --region sa-east-1 --name "/guardia/$Provider-api-key" --type SecureString --overwrite --value $key
