# IOC Analyzer - Application d'analyse d'Indicateurs de Compromission

Application backend Java avec Spring Boot pour l'analyse et l'évaluation automatique d'IOC (Indicateurs de Compromission) comme des hash, URLs, IPs ou domaines.

## 🎯 Fonctionnalités

### MVP
- ✅ Recherche par hash (MD5/SHA1/SHA256) → résultat enrichi depuis VirusTotal
- ✅ Affichage du verdict (malicious/suspicious/harmless)
- ✅ Stockage des résultats dans PostgreSQL
- ✅ API REST sécurisée avec Spring Security
- ✅ Authentification et autorisation
- ✅ Documentation Swagger/OpenAPI
- ✅ Cache Caffeine (TTL 1h)

### Stack Technique
- **Java 21** avec Spring Boot 3
- **Spring Security** avec JWT
- **Spring Data JPA** avec PostgreSQL
- **WebClient** pour les appels HTTP (VirusTotal API v3)
- **Swagger/OpenAPI** pour la documentation
- **Cache Caffeine** avec TTL 1h
- **Docker** pour le packaging

## 🚀 Installation et Configuration

### Prérequis
- Java 21
- Maven 3.8+
- Docker et Docker Compose (optionnel)
- Clé API VirusTotal

### 1. Configuration des variables d'environnement

Créez un fichier `.env` à la racine du projet :

```bash
# VirusTotal API
VIRUSTOTAL_API_KEY=votre_cle_api_virustotal

# Base de données
DB_USERNAME=postgres
DB_PASSWORD=password

# JWT Secret (changez en production)
JWT_SECRET=votre_secret_jwt_tres_long_et_complexe
```

### 2. Base de données PostgreSQL

#### Option A : Docker (recommandé)
```bash
docker-compose up -d postgres
```

#### Option B : Installation locale
```sql
CREATE DATABASE ioc_analyzer;
CREATE USER postgres WITH PASSWORD 'password';
GRANT ALL PRIVILEGES ON DATABASE ioc_analyzer TO postgres;
```

### 3. Compilation et lancement

```bash
# Compiler le projet
mvn clean package

# Lancer l'application
java -jar target/ioc-analyzer-1.0.0.jar
```

### 4. Avec Docker (recommandé)

```bash
# Construire et lancer l'ensemble
docker-compose up --build

# Ou en arrière-plan
docker-compose up -d --build
```

## 📚 API Documentation

Une fois l'application lancée, accédez à la documentation Swagger :

- **Swagger UI** : http://localhost:8080/swagger-ui.html
- **API Docs** : http://localhost:8080/api-docs

## 🔐 Authentification

L'application utilise Spring Security avec JWT. Pour le développement, vous pouvez configurer des utilisateurs en mémoire ou implémenter une authentification personnalisée.

### Endpoints publics
- `GET /api/ioc/health` - Vérification de la santé de l'API
- `GET /swagger-ui/**` - Interface Swagger
- `GET /api-docs/**` - Documentation OpenAPI

### Endpoints protégés
- `POST /api/ioc/lookup` - Analyser un IOC
- `GET /api/ioc/{id}` - Récupérer une analyse par ID
- `GET /api/ioc/value/{iocValue}` - Récupérer une analyse par valeur
- `GET /api/ioc` - Récupérer toutes les analyses
- `GET /api/ioc/type/{iocType}` - Récupérer les analyses par type
- `GET /api/ioc/threat-level/{threatLevel}` - Récupérer les analyses par niveau de menace
- `GET /api/ioc/recent` - Récupérer les analyses récentes
- `DELETE /api/ioc/{id}` - Supprimer une analyse (ADMIN uniquement)

## 📝 Utilisation

### Exemple d'analyse d'un hash

```bash
curl -X POST http://localhost:8080/api/ioc/lookup \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer YOUR_JWT_TOKEN" \
  -d '{
    "iocValue": "44d88612fea8a8f36de82e1278abb02f",
    "iocType": "HASH"
  }'
```

### Réponse exemple

```json
{
  "id": 1,
  "iocValue": "44d88612fea8a8f36de82e1278abb02f",
  "iocType": "HASH",
  "threatLevel": "MALICIOUS",
  "detectionRatio": "45/70",
  "totalVendors": 70,
  "maliciousVendors": 45,
  "description": "EICAR-Test-File",
  "analyzedBy": "user@example.com",
  "createdAt": "2024-01-15T10:30:00",
  "updatedAt": "2024-01-15T10:30:00"
}
```

## 🏗️ Architecture

```
src/main/java/com/soc/iocanalyzer/
├── config/                 # Configurations
│   ├── SecurityConfig.java
│   └── WebClientConfig.java
├── controller/             # Contrôleurs REST
│   └── IocAnalysisController.java
├── dto/                   # Data Transfer Objects
│   ├── IocLookupRequest.java
│   └── IocAnalysisResponse.java
├── model/                 # Modèles de données
│   ├── entity/
│   │   └── IocAnalysis.java
│   ├── enums/
│   │   ├── IocType.java
│   │   └── ThreatLevel.java
│   └── virustotal/
│       └── VirusTotalFileResponse.java
├── repository/            # Repositories JPA
│   └── IocAnalysisRepository.java
└── service/              # Services métier
    ├── ThreatIntelProvider.java
    ├── IocAnalysisService.java
    └── impl/
        └── VirusTotalProvider.java
```

## 🔧 Configuration

### application.yml

```yaml
spring:
  datasource:
    url: jdbc:postgresql://localhost:5432/ioc_analyzer
    username: ${DB_USERNAME:postgres}
    password: ${DB_PASSWORD:password}

virustotal:
  api-key: ${33c1c91d8a953a13f73713a57a5d9dfb886cc5682917e24d01db58e6774041fa}
  base-url: https://www.virustotal.com/gui/user/badre55/apikey
  timeout: 30s

jwt:
  secret: ${JWT_SECRET}
  expiration: 86400000 # 24h
```

## 🧪 Tests

```bash
# Lancer tous les tests
mvn test

# Lancer les tests avec couverture
mvn test jacoco:report
```

## 🚀 Déploiement

### Production

1. **Variables d'environnement** : Configurez toutes les variables sensibles
2. **Base de données** : Utilisez une instance PostgreSQL dédiée
3. **SSL/TLS** : Configurez HTTPS
4. **Monitoring** : Ajoutez des métriques et logs
5. **Backup** : Configurez des sauvegardes de la base de données

### Docker Production

```bash
# Build optimisé
docker build -t ioc-analyzer:latest .

# Lancer avec variables d'environnement
docker run -d \
  -p 8080:8080 \
  -e VIRUSTOTAL_API_KEY=votre_cle \
  -e DB_USERNAME=prod_user \
  -e DB_PASSWORD=prod_password \
  -e JWT_SECRET=votre_secret_production \
  ioc-analyzer:latest
```

## 🔮 Fonctionnalités futures

- [ ] Intégration de sources supplémentaires (OTX, Abuse.ch, etc.)
- [ ] Traitement asynchrone de fichiers batch CSV
- [ ] Liste de surveillance avec cron
- [ ] Export PDF des résultats
- [ ] Interface web React/Vue.js
- [ ] Notifications en temps réel
- [ ] API GraphQL

## 🤝 Contribution

1. Fork le projet
2. Créez une branche feature (`git checkout -b feature/AmazingFeature`)
3. Commit vos changements (`git commit -m 'Add some AmazingFeature'`)
4. Push vers la branche (`git push origin feature/AmazingFeature`)
5. Ouvrez une Pull Request

## 📄 Licence

Ce projet est sous licence MIT. Voir le fichier `LICENSE` pour plus de détails.

## 📞 Support

Pour toute question ou problème :
- Ouvrez une issue sur GitHub
- Contactez l'équipe de développement

---

**Note** : Cette application est destinée à un usage éducatif et de recherche. Assurez-vous de respecter les conditions d'utilisation de VirusTotal et les lois locales concernant la cybersécurité. 