# Extension IOC Analyzer - Support URL, Domaine et IP

## Vue d'ensemble

L'IOC Analyzer a été étendu pour supporter l'analyse des URLs, domaines et adresses IP via l'API VirusTotal, en plus des hash déjà supportés.

## Nouveaux Types d'IOC Supportés

### 1. URL
- **Type**: `URL`
- **Format**: URLs complètes (http:// ou https://)
- **Exemples**: 
  - `https://www.google.com`
  - `http://malware.wicar.org/data/java_jre17_exec.html`
- **API VirusTotal**: `/urls/{base64_encoded_url}`

### 2. Domaine
- **Type**: `DOMAIN`
- **Format**: Nom de domaine sans protocole
- **Exemples**: 
  - `google.com`
  - `github.com`
  - `malware-test.com`
- **API VirusTotal**: `/domains/{domain}`

### 3. Adresse IP
- **Type**: `IP`
- **Format**: Adresse IPv4 ou IPv6
- **Exemples**: 
  - `8.8.8.8`
  - `1.1.1.1`
  - `192.168.1.1`
- **API VirusTotal**: `/ip_addresses/{ip}`

## Fichiers Modifiés/Créés

### Nouveaux Modèles de Réponse
1. **`VirusTotalUrlResponse.java`** - Modèle pour les réponses d'analyse d'URL
2. **`VirusTotalDomainResponse.java`** - Modèle pour les réponses d'analyse de domaine
3. **`VirusTotalIpResponse.java`** - Modèle pour les réponses d'analyse d'IP

### Modifications du Provider
**`VirusTotalProvider.java`** - Extensions ajoutées :
- `analyzeUrl(String url)` - Analyse d'URL avec encodage Base64
- `analyzeDomain(String domain)` - Analyse de domaine
- `analyzeIp(String ip)` - Analyse d'adresse IP
- `mapUrlToIocAnalysis()` - Mapping des réponses URL
- `mapDomainToIocAnalysis()` - Mapping des réponses domaine
- `mapIpToIocAnalysis()` - Mapping des réponses IP
- `calculateThreatLevelFromGenericStats()` - Calcul de menace générique
- `calculateTotalVendorsFromGenericStats()` - Calcul du nombre de moteurs
- Mise à jour de `supportsIocType()` pour supporter tous les types

## Logique de Calcul de Menace

La même logique de calcul de menace que pour les hash est appliquée :

### Niveaux de Menace
- **MALICIOUS**: 5+ moteurs malveillants OU 10%+ des moteurs détectent comme malveillant
- **SUSPICIOUS**: 2+ moteurs malveillants OU 3+ moteurs suspects
- **HARMLESS**: Aucune détection significative
- **UNKNOWN**: Aucune donnée d'analyse disponible

### Informations Additionnelles
- **URL**: URL analysée, détections par moteur
- **Domaine**: Domaine analysé, détections, réputation si disponible
- **IP**: Adresse IP analysée, détections, informations géographiques (pays, AS), réputation

## API REST - Exemples d'Utilisation

### Analyse d'URL
```bash
curl -X POST "http://localhost:8080/api/ioc/analyze" \
  -H "Authorization: Basic dXNlcjpwYXNzd29yZA==" \
  -H "Content-Type: application/json" \
  -d '{
    "iocValue": "https://www.google.com",
    "iocType": "URL"
  }'
```

### Analyse de Domaine
```bash
curl -X POST "http://localhost:8080/api/ioc/analyze" \
  -H "Authorization: Basic dXNlcjpwYXNzd29yZA==" \
  -H "Content-Type: application/json" \
  -d '{
    "iocValue": "google.com",
    "iocType": "DOMAIN"
  }'
```

### Analyse d'IP
```bash
curl -X POST "http://localhost:8080/api/ioc/analyze" \
  -H "Authorization: Basic dXNlcjpwYXNzd29yZA==" \
  -H "Content-Type: application/json" \
  -d '{
    "iocValue": "8.8.8.8",
    "iocType": "IP"
  }'
```

## Tests

### Script de Test Automatisé
Utilisez le script `test_extended_ioc.ps1` pour tester tous les types d'IOC :

```powershell
.\test_extended_ioc.ps1
```

### Tests Manuels
1. **Démarrer l'application** : `mvn spring-boot:run`
2. **Configurer la clé API VirusTotal** dans `.env` ou `application.yml`
3. **Exécuter les tests** avec le script PowerShell ou via curl

## Configuration Requise

### Clé API VirusTotal
```yaml
# application.yml
virustotal:
  api-key: "VOTRE_CLE_API_VIRUSTOTAL"
  base-url: "https://www.virustotal.com/api/v3"
  timeout: 30s
  rate-limit: 4
```

### Variables d'Environnement
```bash
# .env
VIRUSTOTAL_API_KEY=votre_cle_api_ici
```

## Limitations et Considérations

1. **Rate Limiting**: VirusTotal impose des limites de taux (4 requêtes/minute pour les comptes gratuits)
2. **Encodage URL**: Les URLs sont encodées en Base64 pour l'API VirusTotal
3. **Cache**: Les résultats sont mis en cache pendant 1 heure
4. **Authentification**: L'API nécessite une authentification basique (user/password)

## Dépannage

### Erreurs Communes
- **401 Unauthorized**: Vérifiez la clé API VirusTotal
- **429 Too Many Requests**: Respectez les limites de taux
- **404 Not Found**: L'IOC n'existe pas dans la base VirusTotal

### Logs de Debug
Activez les logs DEBUG dans `application.yml` :
```yaml
logging:
  level:
    com.soc.iocanalyzer.service.impl.VirusTotalProvider: DEBUG
```

## Prochaines Étapes

L'architecture est maintenant extensible pour ajouter d'autres fournisseurs de threat intelligence ou d'autres types d'IOC selon les besoins.
