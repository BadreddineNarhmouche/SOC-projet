# Test simple pour VirusTotal API
Write-Host "Testing VirusTotal API..." -ForegroundColor Green

$API_KEY = "33c1c91d8a953a13f73713a57a5d9dfb886cc5682917e24d01db58e6774041fa"
$BASE_URL = "https://www.virustotal.com/api/v3"

Write-Host "API Key: $($API_KEY.Substring(0,8))...$($API_KEY.Substring($API_KEY.Length-4))" -ForegroundColor Cyan

# Test 1: Vérifier la clé API
Write-Host "`n1. Testing API Key..." -ForegroundColor Yellow
try {
    $headers = @{
        "x-apikey" = $API_KEY
        "User-Agent" = "IOC-Analyzer-Test/1.0"
    }
    
    $response = Invoke-WebRequest -Uri "$BASE_URL/users/current" -Headers $headers -Method GET -TimeoutSec 10
    Write-Host "✅ API Key is valid: $($response.StatusCode)" -ForegroundColor Green
} catch {
    Write-Host "❌ API Key validation failed: $($_.Exception.Message)" -ForegroundColor Red
}

# Test 2: Analyser un hash connu
Write-Host "`n2. Testing Hash Analysis..." -ForegroundColor Yellow
$testHash = "44d88612fea8a8f36de82e1278abb02f"  # EICAR test file
Write-Host "Testing hash: $testHash" -ForegroundColor Cyan

try {
    $headers = @{
        "x-apikey" = $API_KEY
        "User-Agent" = "IOC-Analyzer-Test/1.0"
    }
    
    $response = Invoke-WebRequest -Uri "$BASE_URL/files/$testHash" -Headers $headers -Method GET -TimeoutSec 10
    $fileData = $response.Content | ConvertFrom-Json
    
    if ($fileData.data.attributes.last_analysis_stats) {
        $stats = $fileData.data.attributes.last_analysis_stats
        Write-Host "✅ Analysis completed successfully" -ForegroundColor Green
        Write-Host "📊 Stats: Harmless=$($stats.harmless), Malicious=$($stats.malicious)" -ForegroundColor Gray
    } else {
        Write-Host "⚠️ No analysis stats available" -ForegroundColor Yellow
    }
} catch {
    Write-Host "❌ Error analyzing hash: $($_.Exception.Message)" -ForegroundColor Red
}

Write-Host "`n🎉 Test completed!" -ForegroundColor Green 