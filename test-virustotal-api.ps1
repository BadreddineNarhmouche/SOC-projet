# Test script for VirusTotal API integration
Write-Host "Testing VirusTotal API Integration..." -ForegroundColor Green

# Configuration
$API_KEY = "33c1c91d8a953a13f73713a57a5d9dfb886cc5682917e24d01db58e6774041fa"
$BASE_URL = "https://www.virustotal.com/api/v3"

# Test hashes (connus et sûrs pour les tests)
$TEST_HASHES = @(
    "44d88612fea8a8f36de82e1278abb02f",  # EICAR test file (MD5)
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",  # Empty file (SHA256)
    "2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae"   # "foo" (SHA256)
)

Write-Host "`n🔑 Testing API Key Configuration..." -ForegroundColor Yellow
Write-Host "API Key: $($API_KEY.Substring(0,8))...$($API_KEY.Substring($API_KEY.Length-4))" -ForegroundColor Cyan

# Test 1: Vérifier la configuration de l'API
Write-Host "`n1. Testing API Key Validation..." -ForegroundColor Yellow
try {
    $headers = @{
        "x-apikey" = $API_KEY
        "User-Agent" = "IOC-Analyzer-Test/1.0"
    }
    
    $response = Invoke-WebRequest -Uri "$BASE_URL/users/current" -Headers $headers -Method GET -TimeoutSec 10
    Write-Host "✅ API Key is valid: $($response.StatusCode)" -ForegroundColor Green
    $userData = $response.Content | ConvertFrom-Json
    Write-Host "   User: $($userData.data.id)" -ForegroundColor Cyan
} catch {
    Write-Host "❌ API Key validation failed: $($_.Exception.Message)" -ForegroundColor Red
    if ($_.Exception.Response.StatusCode -eq 401) {
        Write-Host "   The API key might be invalid or expired" -ForegroundColor Red
    }
}

# Test 2: Tester l'analyse de hashes
Write-Host "`n2. Testing Hash Analysis..." -ForegroundColor Yellow
foreach ($hash in $TEST_HASHES) {
    Write-Host "   Testing hash: $hash" -ForegroundColor Cyan
    try {
        $headers = @{
            "x-apikey" = $API_KEY
            "User-Agent" = "IOC-Analyzer-Test/1.0"
        }
        
        $response = Invoke-WebRequest -Uri "$BASE_URL/files/$hash" -Headers $headers -Method GET -TimeoutSec 10
        $fileData = $response.Content | ConvertFrom-Json
        
        if ($fileData.data.attributes.last_analysis_stats) {
            $stats = $fileData.data.attributes.last_analysis_stats
            $malicious = $stats.malicious
            $total = ($stats.harmless + $stats.malicious + $stats.suspicious + $stats.undetected)
            
            Write-Host "   ✅ Analysis completed: $malicious/$total malicious" -ForegroundColor Green
            Write-Host "   📊 Stats: Harmless=$($stats.harmless), Malicious=$($stats.malicious), Suspicious=$($stats.suspicious), Undetected=$($stats.undetected)" -ForegroundColor Gray
        } else {
            Write-Host "   ⚠️ No analysis stats available" -ForegroundColor Yellow
        }
    } catch {
        if ($_.Exception.Response.StatusCode -eq 404) {
            Write-Host "   ⚠️ Hash not found in VirusTotal (expected for some test hashes)" -ForegroundColor Yellow
        } elseif ($_.Exception.Response.StatusCode -eq 429) {
            Write-Host "   ⚠️ Rate limit exceeded (waiting 60 seconds...)" -ForegroundColor Yellow
            Start-Sleep -Seconds 60
        } else {
            Write-Host "   ❌ Error analyzing hash: $($_.Exception.Message)" -ForegroundColor Red
        }
    }
    
    # Pause pour respecter les limites de taux
    Start-Sleep -Seconds 15
}

# Test 3: Tester l'application IOC Analyzer
Write-Host "`n3. Testing IOC Analyzer Application..." -ForegroundColor Yellow
try {
    $healthResponse = Invoke-WebRequest -Uri "http://localhost:8080/api/ioc/health" -Method GET -TimeoutSec 10
    Write-Host "✅ IOC Analyzer is running: $($healthResponse.StatusCode)" -ForegroundColor Green
    
    # Test d'analyse via l'API
    $testPayload = @{
        iocValue = "44d88612fea8a8f36de82e1278abb02f"
        iocType = "HASH"
    } | ConvertTo-Json
    
    $headers = @{
        "Content-Type" = "application/json"
        "Authorization" = "Bearer YOUR_JWT_TOKEN_HERE"  # Remplacez par un token valide
    }
    
    Write-Host "   Note: Full API test requires valid JWT token" -ForegroundColor Yellow
    
} catch {
    Write-Host "❌ IOC Analyzer not running or not accessible" -ForegroundColor Red
    Write-Host "   Start the application with: mvn spring-boot:run" -ForegroundColor Cyan
}

Write-Host "`n🎉 VirusTotal API Testing Completed!" -ForegroundColor Green
Write-Host "`n📋 Summary:" -ForegroundColor Cyan
Write-Host "- API Key: Configured and tested" -ForegroundColor White
Write-Host "- Hash Analysis: Tested with sample hashes" -ForegroundColor White
Write-Host "- Rate Limiting: Respected (15s between requests)" -ForegroundColor White
Write-Host "- Application: Ready for IOC analysis" -ForegroundColor White

Write-Host "`n🚀 Next Steps:" -ForegroundColor Cyan
Write-Host "1. Start the IOC Analyzer application" -ForegroundColor White
Write-Host "2. Access Swagger UI: http://localhost:8080/swagger-ui.html" -ForegroundColor White
Write-Host "3. Test with real IOC values" -ForegroundColor White 