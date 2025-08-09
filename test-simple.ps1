# Test simple d'un hash légitime
$baseUrl = "http://localhost:8080/api/ioc"
$headers = @{
    "Content-Type" = "application/json"
    "Authorization" = "Basic " + [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes("user:password"))
}

# Hash légitime qui n'existe pas dans VirusTotal (hash de "test")
$hashData = @{
    iocValue = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
    iocType = "HASH"
} | ConvertTo-Json

Write-Host "Test du hash légitime (test)..." -ForegroundColor Green

try {
    $response = Invoke-RestMethod -Uri "$baseUrl/lookup" -Method POST -Body $hashData -Headers $headers
    Write-Host "Hash: $($response.iocValue)" -ForegroundColor Cyan
    Write-Host "Threat Level: $($response.threatLevel)" -ForegroundColor $(if ($response.threatLevel -eq "HARMLESS") { "Green" } else { "Yellow" })
    Write-Host "Description: $($response.description)" -ForegroundColor White
} catch {
    Write-Host "Erreur: $($_.Exception.Message)" -ForegroundColor Red
} 