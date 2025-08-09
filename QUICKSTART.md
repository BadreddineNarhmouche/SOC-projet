# 🚀 Guide de Démarrage Rapide - IOC Analyzer

## Prérequis

- Java 21
- Maven 3.8+
- Clé API VirusTotal (optionnel pour les tests)

## 🎯 Démarrage Rapide

### 1. Configuration des variables d'environnement

Copiez le fichier d'exemple et configurez vos variables :

```bash
# Windows
copy env.example .env

# Linux/Mac
cp env.example .env
```

Éditez le fichier `.env` avec vos valeurs :

```bash
VIRUSTOTAL_API_KEY=votre_cle_api_virustotal
DB_USERNAME=postgres
DB_PASSWORD=password
JWT_SECRET=votre_secret_jwt_tres_long_et_complexe
```

### 2. Base de données (Option A - Docker)

```bash
# Démarrer PostgreSQL avec Docker
docker-compose up -d postgres
```

### 3. Compilation et lancement

```bash
# Compiler le projet
mvn clean package

# Lancer l'application
java -jar target/ioc-analyzer-1.0.0.jar
```

### 4. Avec Docker (Option B - Recommandé)

```bash
# Construire et lancer l'ensemble
docker-compose up --build
```

## 🧪 Test de l'API

### Utilisateurs par défaut (développement)
- **user** / **password** (rôle USER)
- **admin** / **admin** (rôle ADMIN)

### Test avec curl

```bash
# Test de santé
curl http://localhost:8080/api/ioc/health

# Analyse d'un hash (avec authentification)
curl -X POST http://localhost:8080/api/ioc/lookup \
  -H "Content-Type: application/json" \
  -H "Authorization: Basic dXNlcjpwYXNzd29yZA==" \
  -d '{
    "iocValue": "44d88612fea8a8f36de82e1278abb02f",
    "iocType": "HASH"
  }'
```

### Test avec PowerShell (Windows)

```powershell
# Exécuter le script de test
.\test-api.ps1
```

## 📚 Documentation

Une fois l'application lancée :

- **Swagger UI** : http://localhost:8080/swagger-ui.html
- **API Docs** : http://localhost:8080/api-docs

## 🔍 Endpoints Principaux

| Méthode | Endpoint | Description | Authentification |
|---------|----------|-------------|------------------|
| GET | `/api/ioc/health` | Santé de l'API | ❌ |
| POST | `/api/ioc/lookup` | Analyser un IOC | ✅ |
| GET | `/api/ioc/{id}` | Récupérer une analyse | ✅ |
| GET | `/api/ioc/value/{iocValue}` | Recherche par valeur | ✅ |
| GET | `/api/ioc` | Toutes les analyses | ✅ |
| GET | `/api/ioc/type/{iocType}` | Par type d'IOC | ✅ |
| GET | `/api/ioc/threat-level/{threatLevel}` | Par niveau de menace | ✅ |
| GET | `/api/ioc/recent` | Analyses récentes | ✅ |
| DELETE | `/api/ioc/{id}` | Supprimer une analyse | ✅ (ADMIN) |

## 🎯 Exemples d'utilisation

### Analyser un hash MD5
```json
{
  "iocValue": "44d88612fea8a8f36de82e1278abb02f",
  "iocType": "HASH"
}
```

### Analyser une URL
```json
{
  "iocValue": "http://malicious-site.com/payload.exe",
  "iocType": "URL"
}
```

### Analyser une IP
```json
{
  "iocValue": "192.168.1.100",
  "iocType": "IP"
}
```

### Analyser un domaine
```json
{
  "iocValue": "malicious-domain.com",
  "iocType": "DOMAIN"
}
```

## 🔧 Configuration Avancée

### Variables d'environnement

| Variable | Description | Défaut |
|----------|-------------|---------|
| `VIRUSTOTAL_API_KEY` | Clé API VirusTotal | - |
| `DB_USERNAME` | Nom d'utilisateur PostgreSQL | postgres |
| `DB_PASSWORD` | Mot de passe PostgreSQL | password |
| `JWT_SECRET` | Secret JWT | - |
| `SPRING_PROFILES_ACTIVE` | Profil Spring | dev |

### Profils Spring

- `dev` : Configuration de développement
- `test` : Configuration de test (H2 en mémoire)
- `prod` : Configuration de production

## 🐛 Dépannage

### Erreur de connexion à la base de données
```bash
# Vérifier que PostgreSQL est démarré
docker ps | grep postgres

# Ou redémarrer
docker-compose restart postgres
```

### Erreur VirusTotal API
```bash
# Vérifier votre clé API
echo $VIRUSTOTAL_API_KEY

# Ou définir temporairement
export VIRUSTOTAL_API_KEY=votre_cle
```

### Port déjà utilisé
```bash
# Changer le port dans application.yml
server:
  port: 8081
```

## 📊 Monitoring

### Logs
```bash
# Suivre les logs en temps réel
docker-compose logs -f app

# Ou avec Java
java -jar target/ioc-analyzer-1.0.0.jar --logging.level.com.soc.iocanalyzer=DEBUG
```

### Métriques
- **Actuator** : http://localhost:8080/actuator (si configuré)
- **Health** : http://localhost:8080/api/ioc/health

## 🚀 Déploiement en Production

1. **Sécurité** : Changez tous les mots de passe par défaut
2. **Base de données** : Utilisez une instance PostgreSQL dédiée
3. **SSL/TLS** : Configurez HTTPS
4. **Monitoring** : Ajoutez des métriques et alertes
5. **Backup** : Configurez des sauvegardes automatiques

```bash
# Build optimisé pour production
mvn clean package -DskipTests

# Lancer avec variables de production
java -jar target/ioc-analyzer-1.0.0.jar \
  --spring.profiles.active=prod \
  --virustotal.api-key=$VIRUSTOTAL_API_KEY \
  --jwt.secret=$JWT_SECRET
```

---

**🎉 Félicitations !** Votre application IOC Analyzer est maintenant prête à analyser des indicateurs de compromission ! 