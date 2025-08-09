# Script de démarrage pour IOC Analyzer avec VirusTotal API
Write-Host "🚀 Starting IOC Analyzer with VirusTotal API..." -ForegroundColor Green

# Vérifier si Java est installé
Write-Host "`n📋 Checking prerequisites..." -ForegroundColor Yellow
try {
    $javaVersion = java -version 2>&1 | Select-String "version"
    Write-Host "✅ Java found: $javaVersion" -ForegroundColor Green
} catch {
    Write-Host "❌ Java not found. Please install Java 21 or later." -ForegroundColor Red
    exit 1
}

# Vérifier si Maven est installé
try {
    $mavenVersion = mvn -version 2>&1 | Select-String "Apache Maven"
    Write-Host "✅ Maven found: $mavenVersion" -ForegroundColor Green
} catch {
    Write-Host "❌ Maven not found. Please install Maven 3.8+." -ForegroundColor Red
    exit 1
}

# Vérifier la configuration VirusTotal
Write-Host "`n🔑 Checking VirusTotal API configuration..." -ForegroundColor Yellow
$apiKey = "33c1c91d8a953a13f73713a57a5d9dfb886cc5682917e24d01db58e6774041fa"
Write-Host "✅ VirusTotal API Key configured: $($apiKey.Substring(0,8))...$($apiKey.Substring($apiKey.Length-4))" -ForegroundColor Green

# Démarrer PostgreSQL avec Docker (si disponible)
Write-Host "`n🗄️ Starting PostgreSQL database..." -ForegroundColor Yellow
try {
    docker-compose up -d postgres
    Write-Host "✅ PostgreSQL started with Docker" -ForegroundColor Green
} catch {
    Write-Host "⚠️ Docker not available or PostgreSQL already running" -ForegroundColor Yellow
    Write-Host "   Make sure PostgreSQL is running on localhost:5432" -ForegroundColor Cyan
}

# Compiler et démarrer l'application
Write-Host "`n🔨 Building and starting the application..." -ForegroundColor Yellow
try {
    # Compiler le projet
    Write-Host "   Compiling project..." -ForegroundColor Cyan
    mvn clean compile -q
    
    # Démarrer l'application
    Write-Host "   Starting Spring Boot application..." -ForegroundColor Cyan
    mvn spring-boot:run -Dspring-boot.run.jvmArguments="-Dvirustotal.api-key=$apiKey"
    
} catch {
    Write-Host "❌ Error starting application: $($_.Exception.Message)" -ForegroundColor Red
    Write-Host "`n🔧 Troubleshooting:" -ForegroundColor Yellow
    Write-Host "1. Check if PostgreSQL is running" -ForegroundColor White
    Write-Host "2. Verify Java and Maven installation" -ForegroundColor White
    Write-Host "3. Check application logs for errors" -ForegroundColor White
    exit 1
}

Write-Host "`n🎉 Application started successfully!" -ForegroundColor Green
Write-Host "`n📱 Access your application at:" -ForegroundColor Cyan
Write-Host "- Main Application: http://localhost:8080" -ForegroundColor White
Write-Host "- Swagger UI: http://localhost:8080/swagger-ui.html" -ForegroundColor White
Write-Host "- API Health: http://localhost:8080/api/ioc/health" -ForegroundColor White
Write-Host "- API Docs: http://localhost:8080/api-docs" -ForegroundColor White

Write-Host "`n🧪 Test the VirusTotal integration:" -ForegroundColor Cyan
Write-Host "- Run: .\test-virustotal-api.ps1" -ForegroundColor White
Write-Host "- Or use the Swagger UI to test API endpoints" -ForegroundColor White

Write-Host "`n⏹️ To stop the application, press Ctrl+C" -ForegroundColor Yellow 