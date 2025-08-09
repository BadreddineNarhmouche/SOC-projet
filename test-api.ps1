# Test script for IOC Analyzer API
Write-Host "Testing IOC Analyzer API..." -ForegroundColor Green

# Test 1: Health Check
Write-Host "`n1. Testing Health Check..." -ForegroundColor Yellow
try {
    $healthResponse = Invoke-WebRequest -Uri "http://localhost:8080/actuator/health" -Method GET -TimeoutSec 10
    Write-Host "✅ Health Check: $($healthResponse.StatusCode)" -ForegroundColor Green
} catch {
    Write-Host "❌ Health Check Failed: $($_.Exception.Message)" -ForegroundColor Red
}

# Test 2: Swagger UI
Write-Host "`n2. Testing Swagger UI..." -ForegroundColor Yellow
try {
    $swaggerResponse = Invoke-WebRequest -Uri "http://localhost:8080/swagger-ui.html" -Method GET -TimeoutSec 10
    Write-Host "✅ Swagger UI: $($swaggerResponse.StatusCode)" -ForegroundColor Green
} catch {
    Write-Host "❌ Swagger UI Failed: $($_.Exception.Message)" -ForegroundColor Red
}

# Test 3: H2 Console
Write-Host "`n3. Testing H2 Console..." -ForegroundColor Yellow
try {
    $h2Response = Invoke-WebRequest -Uri "http://localhost:8080/h2-console" -Method GET -TimeoutSec 10
    Write-Host "✅ H2 Console: $($h2Response.StatusCode)" -ForegroundColor Green
} catch {
    Write-Host "❌ H2 Console Failed: $($_.Exception.Message)" -ForegroundColor Red
}

# Test 4: API Documentation
Write-Host "`n4. Testing API Documentation..." -ForegroundColor Yellow
try {
    $apiDocsResponse = Invoke-WebRequest -Uri "http://localhost:8080/api-docs" -Method GET -TimeoutSec 10
    Write-Host "✅ API Documentation: $($apiDocsResponse.StatusCode)" -ForegroundColor Green
} catch {
    Write-Host "❌ API Documentation Failed: $($_.Exception.Message)" -ForegroundColor Red
}

Write-Host "`n🎉 Application Testing Completed!" -ForegroundColor Green
Write-Host "`nAccess your application at:" -ForegroundColor Cyan
Write-Host "- Main Application: http://localhost:8080" -ForegroundColor White
Write-Host "- Swagger UI: http://localhost:8080/swagger-ui.html" -ForegroundColor White
Write-Host "- H2 Console: http://localhost:8080/h2-console" -ForegroundColor White
Write-Host "- API Docs: http://localhost:8080/api-docs" -ForegroundColor White 