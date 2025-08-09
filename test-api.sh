#!/bin/bash

# Script de test pour l'API IOC Analyzer
# Assurez-vous que l'application est démarrée sur le port 8080

echo "🧪 Test de l'API IOC Analyzer"
echo "================================"

# Test de santé de l'API
echo "1. Test de santé de l'API..."
curl -s http://localhost:8080/api/ioc/health
echo -e "\n"

# Test de la documentation Swagger
echo "2. Vérification de la documentation Swagger..."
curl -s -o /dev/null -w "Status: %{http_code}\n" http://localhost:8080/swagger-ui.html
echo -e "\n"

# Test d'analyse d'un hash (sans authentification pour l'instant)
echo "3. Test d'analyse d'un hash..."
curl -X POST http://localhost:8080/api/ioc/lookup \
  -H "Content-Type: application/json" \
  -d '{
    "iocValue": "44d88612fea8a8f36de82e1278abb02f",
    "iocType": "HASH"
  }' \
  -s | jq '.' 2>/dev/null || echo "Réponse reçue (jq non disponible)"

echo -e "\n"
echo "✅ Tests terminés !"
echo ""
echo "📚 Documentation disponible sur :"
echo "   - Swagger UI: http://localhost:8080/swagger-ui.html"
echo "   - API Docs: http://localhost:8080/api-docs"
echo ""
echo "🔧 Pour démarrer l'application :"
echo "   java -jar target/ioc-analyzer-1.0.0.jar"
echo ""
echo "🐳 Ou avec Docker :"
echo "   docker-compose up --build" 