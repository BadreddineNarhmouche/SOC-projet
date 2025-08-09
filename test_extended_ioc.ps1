# Script de test étendu pour IOC Analyzer - Support URL, Domaine et IP
# Ce script teste les nouvelles fonctionnalités d'analyse pour tous les types d'IOC

Write-Host "=== Test IOC Analyzer - Extension URL/Domaine/IP ===" -ForegroundColor Green
Write-Host ""

# Configuration
$baseUrl = "http://localhost:8080/api/ioc"
$username = "user"
$password = "password"

# Créer les credentials pour l'authentification basique
$credentials = [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes("${username}:${password}"))
$headers = @{
    "Authorization" = "Basic $credentials"
    "Content-Type" = "application/json"
}

# Fonction pour tester un IOC
function Test-IOC {
    param(
        [string]$iocValue,
        [string]$iocType,
        [string]$description
    )
    
    Write-Host "Test: $description" -ForegroundColor Yellow
    Write-Host "IOC: $iocValue ($iocType)"
    
    $body = @{
        iocValue = $iocValue
        iocType = $iocType
    } | ConvertTo-Json
    
    try {
        $response = Invoke-RestMethod -Uri "$baseUrl/analyze" -Method POST -Headers $headers -Body $body
        Write-Host "✓ Succès - Niveau de menace: $($response.threatLevel)" -ForegroundColor Green
        Write-Host "  Description: $($response.description)" -ForegroundColor Cyan
        Write-Host ""
        return $true
    }
    catch {
        Write-Host "✗ Erreur: $($_.Exception.Message)" -ForegroundColor Red
        Write-Host ""
        return $false
    }
}

# Vérifier que l'application est démarrée
Write-Host "Vérification de la connexion à l'application..." -ForegroundColor Blue
try {
    $healthCheck = Invoke-RestMethod -Uri "http://localhost:8080/actuator/health" -Method GET
    Write-Host "✓ Application accessible" -ForegroundColor Green
    Write-Host ""
}
catch {
    Write-Host "✗ Application non accessible. Démarrez l'application d'abord." -ForegroundColor Red
    exit 1
}

# Tests des différents types d'IOC
$testResults = @()

Write-Host "=== TESTS HASH (existant) ===" -ForegroundColor Magenta
$testResults += Test-IOC -iocValue "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" -iocType "HASH" -description "Hash SHA256 de fichier vide"
$testResults += Test-IOC -iocValue "44d88612fea8a8f36de82e1278abb02f" -iocType "HASH" -description "Hash MD5 de test"

Write-Host "=== TESTS URL (nouveau) ===" -ForegroundColor Magenta
$testResults += Test-IOC -iocValue "https://www.google.com" -iocType "URL" -description "URL légitime - Google"
$testResults += Test-IOC -iocValue "http://malware.wicar.org/data/java_jre17_exec.html" -iocType "URL" -description "URL de test malware"
$testResults += Test-IOC -iocValue "https://github.com" -iocType "URL" -description "URL légitime - GitHub"

Write-Host "=== TESTS DOMAIN (nouveau) ===" -ForegroundColor Magenta
$testResults += Test-IOC -iocValue "google.com" -iocType "DOMAIN" -description "Domaine légitime - Google"
$testResults += Test-IOC -iocValue "github.com" -iocType "DOMAIN" -description "Domaine légitime - GitHub"
$testResults += Test-IOC -iocValue "malware-test.com" -iocType "DOMAIN" -description "Domaine de test"

Write-Host "=== TESTS IP (nouveau) ===" -ForegroundColor Magenta
$testResults += Test-IOC -iocValue "8.8.8.8" -iocType "IP" -description "IP légitime - DNS Google"
$testResults += Test-IOC -iocValue "1.1.1.1" -iocType "IP" -description "IP légitime - DNS Cloudflare"
$testResults += Test-IOC -iocValue "192.168.1.1" -iocType "IP" -description "IP privée"

# Résumé des tests
Write-Host "=== RÉSUMÉ DES TESTS ===" -ForegroundColor Green
$successCount = ($testResults | Where-Object { $_ -eq $true }).Count
$totalCount = $testResults.Count

Write-Host "Tests réussis: $successCount/$totalCount" -ForegroundColor $(if ($successCount -eq $totalCount) { "Green" } else { "Yellow" })

if ($successCount -eq $totalCount) {
    Write-Host "✓ Tous les tests ont réussi ! L'extension fonctionne correctement." -ForegroundColor Green
} else {
    Write-Host "⚠ Certains tests ont échoué. Vérifiez la configuration de l'API VirusTotal." -ForegroundColor Yellow
}

Write-Host ""
Write-Host "Note: Assurez-vous d'avoir configuré une clé API VirusTotal valide dans .env ou application.yml" -ForegroundColor Cyan
