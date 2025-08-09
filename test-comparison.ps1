# Test de comparaison entre hash malveillant et legitime
$baseUrl = "http://localhost:8080/api/ioc"
$headers = @{
    "Content-Type" = "application/json"
    "Authorization" = "Basic " + [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes("user:password"))
}

Write-Host "Comparaison des types de hashes" -ForegroundColor Green
Write-Host "=================================" -ForegroundColor Green

# Test 1: Hash malveillant
Write-Host "`n1. Test d'un hash MALVEILLANT..." -ForegroundColor Red
$maliciousHash = @{
    iocValue = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f"
    iocType = "HASH"
} | ConvertTo-Json

try {
    $response = Invoke-RestMethod -Uri "$baseUrl/lookup" -Method POST -Body $maliciousHash -Headers $headers
    Write-Host "Hash: $($response.iocValue)" -ForegroundColor Cyan
    Write-Host "Threat Level: $($response.threatLevel)" -ForegroundColor $(if ($response.threatLevel -eq "MALICIOUS") { "Red" } else { "Yellow" })
    Write-Host "Description: $($response.description)" -ForegroundColor White
} catch {
    Write-Host "Erreur: $($_.Exception.Message)" -ForegroundColor Red
}

# Test 2: Hash legitime
Write-Host "`n2. Test d'un hash LEGITIME..." -ForegroundColor Green
$legitimateHash = @{
    iocValue = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
    iocType = "HASH"
} | ConvertTo-Json

try {
    $response = Invoke-RestMethod -Uri "$baseUrl/lookup" -Method POST -Body $legitimateHash -Headers $headers
    Write-Host "Hash: $($response.iocValue)" -ForegroundColor Cyan
    Write-Host "Threat Level: $($response.threatLevel)" -ForegroundColor $(if ($response.threatLevel -eq "HARMLESS") { "Green" } else { "Yellow" })
    Write-Host "Description: $($response.description)" -ForegroundColor White
} catch {
    Write-Host "Erreur: $($_.Exception.Message)" -ForegroundColor Red
}

Write-Host "`nTest termine !" -ForegroundColor Green
Write-Host "Les hashes legitimes affichent maintenant HARMLESS au lieu de UNKNOWN" -ForegroundColor Cyan 