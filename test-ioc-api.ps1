# Script de test pour l'API IOC Analyzer
Write-Host "Test de l'API IOC Analyzer" -ForegroundColor Green
Write-Host "================================" -ForegroundColor Green

# Configuration
$baseUrl = "http://localhost:8080/api/ioc"
$headers = @{
    "Content-Type" = "application/json"
    "Authorization" = "Basic " + [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes("user:password"))
}

# Test 1: Health Check
Write-Host "`n1. Test de sante de l'API..." -ForegroundColor Yellow
try {
    $healthResponse = Invoke-RestMethod -Uri "$baseUrl/health" -Method GET
    Write-Host "OK Health Check: $healthResponse" -ForegroundColor Green
} catch {
    Write-Host "ERREUR Health Check: $($_.Exception.Message)" -ForegroundColor Red
}

# Test 2: Analyser un hash malveillant
Write-Host "`n2. Test d'analyse d'un hash malveillant..." -ForegroundColor Yellow
$hashData = @{
    iocValue = "44d88612fea8a8f36de82e1278abb02f"
    iocType = "HASH"
} | ConvertTo-Json

try {
    $hashResponse = Invoke-RestMethod -Uri "$baseUrl/lookup" -Method POST -Body $hashData -Headers $headers
    Write-Host "OK Hash Analysis: $($hashResponse.iocValue) - Threat Level: $($hashResponse.threatLevel)" -ForegroundColor Green
} catch {
    Write-Host "ERREUR Hash Analysis: $($_.Exception.Message)" -ForegroundColor Red
}

# Test 3: Analyser une URL suspecte
Write-Host "`n3. Test d'analyse d'une URL suspecte..." -ForegroundColor Yellow
$urlData = @{
    iocValue = "http://malicious.example.com"
    iocType = "URL"
} | ConvertTo-Json

try {
    $urlResponse = Invoke-RestMethod -Uri "$baseUrl/lookup" -Method POST -Body $urlData -Headers $headers
    Write-Host "OK URL Analysis: $($urlResponse.iocValue) - Threat Level: $($urlResponse.threatLevel)" -ForegroundColor Green
} catch {
    Write-Host "ERREUR URL Analysis: $($_.Exception.Message)" -ForegroundColor Red
}

# Test 4: Analyser une IP
Write-Host "`n4. Test d'analyse d'une IP..." -ForegroundColor Yellow
$ipData = @{
    iocValue = "192.168.1.100"
    iocType = "IP"
} | ConvertTo-Json

try {
    $ipResponse = Invoke-RestMethod -Uri "$baseUrl/lookup" -Method POST -Body $ipData -Headers $headers
    Write-Host "OK IP Analysis: $($ipResponse.iocValue) - Threat Level: $($ipResponse.threatLevel)" -ForegroundColor Green
} catch {
    Write-Host "ERREUR IP Analysis: $($_.Exception.Message)" -ForegroundColor Red
}

# Test 5: Recuperer toutes les analyses
Write-Host "`n5. Test de recuperation de toutes les analyses..." -ForegroundColor Yellow
try {
    $allAnalyses = Invoke-RestMethod -Uri "$baseUrl" -Method GET -Headers $headers
    Write-Host "OK All Analyses: $($allAnalyses.Count) analyses trouvees" -ForegroundColor Green
} catch {
    Write-Host "ERREUR Get All Analyses: $($_.Exception.Message)" -ForegroundColor Red
}

# Test 6: Recuperer les analyses recentes
Write-Host "`n6. Test de recuperation des analyses recentes..." -ForegroundColor Yellow
try {
    $recentAnalyses = Invoke-RestMethod -Uri "$baseUrl/recent" -Method GET -Headers $headers
    Write-Host "OK Recent Analyses: $($recentAnalyses.Count) analyses recentes" -ForegroundColor Green
} catch {
    Write-Host "ERREUR Get Recent Analyses: $($_.Exception.Message)" -ForegroundColor Red
}

Write-Host "`nTests termines !" -ForegroundColor Green
Write-Host "`nAccedez a votre application :" -ForegroundColor Cyan
Write-Host "- Swagger UI: http://localhost:8080/swagger-ui.html" -ForegroundColor White
Write-Host "- H2 Console: http://localhost:8080/h2-console" -ForegroundColor White
Write-Host "- API Base URL: http://localhost:8080/api/ioc" -ForegroundColor White
Write-Host "`nIdentifiants par defaut :" -ForegroundColor Yellow
Write-Host "- Username: user, Password: password" -ForegroundColor White
Write-Host "- Username: admin, Password: admin" -ForegroundColor White 