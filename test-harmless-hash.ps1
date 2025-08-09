# Script de test pour les hashes légitimes
Write-Host "Test des hashes légitimes - HARMLESS" -ForegroundColor Green
Write-Host "=====================================" -ForegroundColor Green

# Configuration
$baseUrl = "http://localhost:8080/api/ioc"
$headers = @{
    "Content-Type" = "application/json"
    "Authorization" = "Basic " + [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes("user:password"))
}

# Hashes légitimes à tester
$legitimateHashes = @(
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",  # Fichier vide
    "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae",  # "foo"
    "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",  # "test"
    "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"   # "hello"
)

# Test de santé
Write-Host "`n1. Test de santé de l'API..." -ForegroundColor Yellow
try {
    $healthResponse = Invoke-RestMethod -Uri "$baseUrl/health" -Method GET
    Write-Host "✅ Health Check: $healthResponse" -ForegroundColor Green
} catch {
    Write-Host "❌ Health Check Failed: $($_.Exception.Message)" -ForegroundColor Red
    exit
}

# Test des hashes légitimes
Write-Host "`n2. Test des hashes légitimes..." -ForegroundColor Yellow
foreach ($hash in $legitimateHashes) {
    Write-Host "`nTest du hash: $hash" -ForegroundColor Cyan
    
    $hashData = @{
        iocValue = $hash
        iocType = "HASH"
    } | ConvertTo-Json

    try {
        $response = Invoke-RestMethod -Uri "$baseUrl/lookup" -Method POST -Body $hashData -Headers $headers
        Write-Host "✅ Hash: $($response.iocValue)" -ForegroundColor Green
        Write-Host "   Threat Level: $($response.threatLevel)" -ForegroundColor $(if ($response.threatLevel -eq "HARMLESS") { "Green" } else { "Yellow" })
        Write-Host "   Description: $($response.description)" -ForegroundColor White
    } catch {
        Write-Host "❌ Erreur: $($_.Exception.Message)" -ForegroundColor Red
    }
}

Write-Host "`n✅ Tests terminés !" -ForegroundColor Green
Write-Host "`nLes hashes légitimes devraient maintenant afficher 'HARMLESS' au lieu de 'UNKNOWN'" -ForegroundColor Cyan 