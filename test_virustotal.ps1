# Script de test pour l'API VirusTotal
Write-Host "=== Test de l'API VirusTotal IOC Analyzer ===" -ForegroundColor Green

# Vérifier si la clé API est configurée
$apiKey = $env:VIRUSTOTAL_API_KEY
if (-not $apiKey -or $apiKey -eq "CHANGEZ_CETTE_CLE_API") {
    Write-Host "ATTENTION: Clé API VirusTotal non configurée!" -ForegroundColor Red
    Write-Host "1. Obtenez une clé gratuite sur: https://www.virustotal.com/gui/join-us" -ForegroundColor Yellow
    Write-Host "2. Configurez la variable: set VIRUSTOTAL_API_KEY=votre_cle_api" -ForegroundColor Yellow
    Write-Host ""
}

# Démarrer l'application en arrière-plan
Write-Host "Démarrage de l'application..." -ForegroundColor Blue
$process = Start-Process -FilePath "mvn" -ArgumentList "spring-boot:run" -WorkingDirectory "." -PassThru -WindowStyle Hidden

# Attendre que l'application démarre
Write-Host "Attente du démarrage (30 secondes)..." -ForegroundColor Blue
Start-Sleep -Seconds 30

# Tests avec des hashes connus
$baseUrl = "http://localhost:8081/api/ioc"
$headers = @{
    "Content-Type" = "application/json"
    "Authorization" = "Basic " + [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes("user:password"))
}

Write-Host "=== Tests des hashes ===" -ForegroundColor Green

# Test 1: Hash EICAR (malware test)
Write-Host "Test 1: Hash EICAR (devrait être MALICIOUS)" -ForegroundColor Yellow
$eicarHash = "44d88612fea8a8f36de82e1278abb02f"
$body = @{
    iocValue = $eicarHash
    iocType = "HASH"
} | ConvertTo-Json

try {
    $response = Invoke-RestMethod -Uri "$baseUrl/analyze" -Method POST -Headers $headers -Body $body
    Write-Host "Résultat: $($response.threatLevel) - $($response.description)" -ForegroundColor Cyan
} catch {
    Write-Host "Erreur: $($_.Exception.Message)" -ForegroundColor Red
}

Start-Sleep -Seconds 2

# Test 2: Hash fichier vide (devrait être HARMLESS)
Write-Host "Test 2: Hash fichier vide (devrait être HARMLESS)" -ForegroundColor Yellow
$emptyHash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
$body = @{
    iocValue = $emptyHash
    iocType = "HASH"
} | ConvertTo-Json

try {
    $response = Invoke-RestMethod -Uri "$baseUrl/analyze" -Method POST -Headers $headers -Body $body
    Write-Host "Résultat: $($response.threatLevel) - $($response.description)" -ForegroundColor Cyan
} catch {
    Write-Host "Erreur: $($_.Exception.Message)" -ForegroundColor Red
}

Start-Sleep -Seconds 2

# Test 3: Hash aléatoire (devrait être UNKNOWN ou NOT_FOUND)
Write-Host "Test 3: Hash aléatoire (devrait être UNKNOWN)" -ForegroundColor Yellow
$randomHash = "1234567890abcdef1234567890abcdef12345678"
$body = @{
    iocValue = $randomHash
    iocType = "HASH"
} | ConvertTo-Json

try {
    $response = Invoke-RestMethod -Uri "$baseUrl/analyze" -Method POST -Headers $headers -Body $body
    Write-Host "Résultat: $($response.threatLevel) - $($response.description)" -ForegroundColor Cyan
} catch {
    Write-Host "Erreur: $($_.Exception.Message)" -ForegroundColor Red
}

# Arrêter l'application
Write-Host "Arrêt de l'application..." -ForegroundColor Blue
Stop-Process -Id $process.Id -Force -ErrorAction SilentlyContinue

Write-Host "=== Tests terminés ===" -ForegroundColor Green
