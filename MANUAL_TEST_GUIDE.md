# Guide de Test Manuel - API VirusTotal

## Prérequis

1. **Configurer la clé API VirusTotal :**
   ```bash
   # Windows PowerShell
   $env:VIRUSTOTAL_API_KEY = "votre_cle_api_ici"
   
   # Windows CMD
   set VIRUSTOTAL_API_KEY=votre_cle_api_ici
   ```

2. **Démarrer l'application :**
   ```bash
   mvn spring-boot:run
   ```

## Tests manuels avec curl/PowerShell

### Test 1: Hash EICAR (Malware de test)
```powershell
$headers = @{
    "Content-Type" = "application/json"
    "Authorization" = "Basic " + [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes("user:password"))
}

$body = @{
    iocValue = "44d88612fea8a8f36de82e1278abb02f"
    iocType = "HASH"
} | ConvertTo-Json

Invoke-RestMethod -Uri "http://localhost:8081/api/ioc/analyze" -Method POST -Headers $headers -Body $body
```

**Résultat attendu :** `MALICIOUS` avec description détaillée

### Test 2: Hash fichier vide
```powershell
$body = @{
    iocValue = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    iocType = "HASH"
} | ConvertTo-Json

Invoke-RestMethod -Uri "http://localhost:8081/api/ioc/analyze" -Method POST -Headers $headers -Body $body
```

**Résultat attendu :** `HARMLESS` ou `UNKNOWN`

### Test 3: Hash inconnu
```powershell
$body = @{
    iocValue = "1234567890abcdef1234567890abcdef12345678"
    iocType = "HASH"
} | ConvertTo-Json

Invoke-RestMethod -Uri "http://localhost:8081/api/ioc/analyze" -Method POST -Headers $headers -Body $body
```

**Résultat attendu :** `UNKNOWN` avec message "IOC non trouvé"

## Vérification des logs

Surveillez les logs de l'application pour voir :
- Les appels à l'API VirusTotal
- Les statistiques de détection détaillées
- Les calculs de niveau de menace

## Interface Swagger

Accédez à http://localhost:8081/swagger-ui.html pour tester via l'interface graphique.

## Hashes de test recommandés

- **EICAR (malware test) :** `44d88612fea8a8f36de82e1278abb02f`
- **Fichier vide :** `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`
- **Hash Windows Calculator :** `9b9f8b1c8f1e1f1e1f1e1f1e1f1e1f1e` (exemple)

## Vérification des améliorations

1. **Descriptions détaillées :** Les résultats doivent inclure le nombre de moteurs de détection
2. **Calcul intelligent :** Les niveaux de menace basés sur les pourcentages, pas seulement la présence
3. **Logs détaillés :** Statistiques complètes dans les logs DEBUG
4. **Pas de faux positifs :** Les hashes de mots de passe ne sont plus marqués comme légitimes
