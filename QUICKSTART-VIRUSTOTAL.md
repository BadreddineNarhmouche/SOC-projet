# 🚀 Guide de Démarrage Rapide - IOC Analyzer avec VirusTotal API

## ✅ Configuration Prête

Votre application IOC Analyzer est maintenant configurée avec votre clé API VirusTotal :
```
33c1c91d8a953a13f73713a57a5d9dfb886cc5682917e24d01db58e6774041fa
```

## 🎯 Démarrage Rapide

### 1. Démarrer l'Application

```powershell
# Option 1: Script automatique (recommandé)
.\start-app.ps1

# Option 2: Manuel
mvn spring-boot:run
```

### 2. Tester l'API VirusTotal

```powershell
# Tester la connexion à VirusTotal
.\test-virustotal-api.ps1
```

### 3. Accéder à l'Interface

- **Swagger UI** : http://localhost:8080/swagger-ui.html
- **API Health** : http://localhost:8080/api/ioc/health
- **API Docs** : http://localhost:8080/api-docs

## 🔍 Utilisation de l'API

### Analyser un Hash

```bash
curl -X POST http://localhost:8080/api/ioc/lookup \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer YOUR_JWT_TOKEN" \
  -d '{
    "iocValue": "44d88612fea8a8f36de82e1278abb02f",
    "iocType": "HASH"
  }'
```

### Exemples de Hashes à Tester

| Hash | Type | Description |
|------|------|-------------|
| `44d88612fea8a8f36de82e1278abb02f` | MD5 | EICAR test file |
| `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` | SHA256 | Fichier vide |
| `2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae` | SHA256 | "foo" |

## 📊 Fonctionnalités

### ✅ Implémentées
- ✅ Analyse de hashes (MD5, SHA1, SHA256)
- ✅ Intégration VirusTotal API v3
- ✅ Cache intelligent (TTL 1h)
- ✅ Gestion des limites de taux
- ✅ Détection de fichiers légitimes
- ✅ API REST sécurisée
- ✅ Documentation Swagger

### 🔄 En Cours
- 🔄 Support des URLs
- 🔄 Support des IPs
- 🔄 Support des domaines

## 🛡️ Sécurité

### Authentification
L'application utilise Spring Security avec JWT. Pour le développement :
- Utilisez le Swagger UI pour obtenir un token
- Ou configurez des utilisateurs en mémoire

### Limites API
- **VirusTotal Gratuit** : 4 requêtes/minute
- **Cache** : 1 heure par hash
- **Rate Limiting** : Géré automatiquement

## 🐛 Dépannage

### Problèmes Courants

#### 1. Erreur "API key invalid"
```bash
# Vérifiez que la clé API est correcte
echo "33c1c91d8a953a13f73713a57a5d9dfb886cc5682917e24d01db58e6774041fa"
```

#### 2. Erreur "Rate limit exceeded"
```bash
# Attendez 60 secondes entre les requêtes
# L'application gère automatiquement les limites
```

#### 3. Erreur de base de données
```bash
# Démarrer PostgreSQL
docker-compose up -d postgres

# Ou installer PostgreSQL localement
```

### Logs de Débogage

```bash
# Activer les logs détaillés
mvn spring-boot:run -Dlogging.level.com.soc.iocanalyzer=DEBUG
```

## 📈 Monitoring

### Métriques Disponibles
- Nombre de requêtes par minute
- Taux de cache hit/miss
- Erreurs API VirusTotal
- Temps de réponse moyen

### Logs Importants
```bash
# Logs d'analyse IOC
tail -f logs/ioc-analyzer.log | grep "VirusTotal"

# Logs d'erreur
tail -f logs/ioc-analyzer.log | grep "ERROR"
```

## 🔧 Configuration Avancée

### Variables d'Environnement

```bash
# VirusTotal
VIRUSTOTAL_API_KEY=33c1c91d8a953a13f73713a57a5d9dfb886cc5682917e24d01db58e6774041fa
VIRUSTOTAL_RATE_LIMIT=4

# Base de données
DB_USERNAME=postgres
DB_PASSWORD=password

# JWT
JWT_SECRET=votre_secret_jwt_tres_long_et_complexe
```

### Configuration Docker

```bash
# Démarrer avec Docker
docker-compose up --build

# Variables d'environnement Docker
docker run -e VIRUSTOTAL_API_KEY=33c1c91d8a953a13f73713a57a5d9dfb886cc5682917e24d01db58e6774041fa ioc-analyzer
```

## 🎯 Prochaines Étapes

1. **Tester l'API** avec des hashes réels
2. **Configurer l'authentification** pour la production
3. **Ajouter des sources supplémentaires** (OTX, Abuse.ch)
4. **Implémenter le support des URLs/IPs**
5. **Créer une interface web**

## 📞 Support

- **Documentation** : Voir le README.md principal
- **Issues** : Créez une issue sur GitHub
- **API VirusTotal** : https://developers.virustotal.com/

---

**Note** : Cette application est destinée à un usage éducatif et de recherche. Respectez les conditions d'utilisation de VirusTotal et les lois locales. 