package com.soc.iocanalyzer.service.impl;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.soc.iocanalyzer.model.entity.IocAnalysis;
import com.soc.iocanalyzer.model.enums.ThreatLevel;
import com.soc.iocanalyzer.model.virustotal.VirusTotalFileResponse;
import com.soc.iocanalyzer.model.virustotal.VirusTotalUrlResponse;
import com.soc.iocanalyzer.model.virustotal.VirusTotalDomainResponse;
import com.soc.iocanalyzer.model.virustotal.VirusTotalIpResponse;
import com.soc.iocanalyzer.service.ThreatIntelProvider;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.cache.annotation.Cacheable;
import org.springframework.stereotype.Service;
import org.springframework.web.reactive.function.client.WebClient;
import org.springframework.web.reactive.function.client.WebClientResponseException;
import reactor.core.publisher.Mono;

import java.time.Duration;

@Service
public class VirusTotalProvider implements ThreatIntelProvider {

    private static final Logger logger = LoggerFactory.getLogger(VirusTotalProvider.class);
    
    private final WebClient webClient;
    private final ObjectMapper objectMapper;
    private final String apiKey;
    private final String baseUrl;
    private final Duration timeout;
    private final int rateLimit;

    public VirusTotalProvider(WebClient.Builder webClientBuilder, ObjectMapper objectMapper,
                             @Value("${virustotal.api-key}") String apiKey,
                             @Value("${virustotal.base-url}") String baseUrl,
                             @Value("${virustotal.timeout}") Duration timeout,
                             @Value("${virustotal.rate-limit:4}") int rateLimit) {
        this.apiKey = apiKey;
        this.baseUrl = baseUrl;
        this.timeout = timeout;
        this.rateLimit = rateLimit;

        // Validation de la clé API
        if (apiKey == null || apiKey.trim().isEmpty()) {
            logger.error("VirusTotal API key is not configured!");
            throw new IllegalStateException("VirusTotal API key is required");
        }

        logger.info("Initializing VirusTotal provider with API key: {}...{}",
                   apiKey.substring(0, 8), apiKey.substring(apiKey.length() - 4));

        this.webClient = webClientBuilder
                .baseUrl(baseUrl)
                .defaultHeader("x-apikey", apiKey)
                .defaultHeader("User-Agent", "IOC-Analyzer/1.0")
                .build();
        this.objectMapper = objectMapper;
    }

    @Override
    @Cacheable(value = "iocAnalysis", key = "#iocValue + '_' + #iocType")
    public IocAnalysis analyzeIoc(String iocValue, String iocType) {
        logger.info("Analyzing IOC: {} of type: {}", iocValue, iocType);
        
        try {
            if ("HASH".equalsIgnoreCase(iocType)) {
                return analyzeHash(iocValue);
            } else if ("URL".equalsIgnoreCase(iocType)) {
                return analyzeUrl(iocValue);
            } else if ("DOMAIN".equalsIgnoreCase(iocType)) {
                return analyzeDomain(iocValue);
            } else if ("IP".equalsIgnoreCase(iocType)) {
                return analyzeIp(iocValue);
            } else {
                logger.warn("IOC type {} not yet supported by VirusTotal provider", iocType);
                return createUnknownAnalysis(iocValue, iocType);
            }
        } catch (Exception e) {
            logger.error("Error analyzing IOC: {}", iocValue, e);
            return createErrorAnalysis(iocValue, iocType, e.getMessage());
        }
    }

    private IocAnalysis analyzeHash(String hash) {
        String url = "/files/" + hash;
        
        logger.debug("Calling VirusTotal API for hash: {}", hash);
        
        return webClient.get()
                .uri(url)
                .retrieve()
                .bodyToMono(VirusTotalFileResponse.class)
                .timeout(timeout)
                .map(this::mapToIocAnalysis)
                .onErrorResume(WebClientResponseException.NotFound.class, e -> {
                    logger.warn("Hash not found in VirusTotal: {}", hash);
                    return Mono.just(createNotFoundAnalysis(hash, "HASH"));
                })
                .onErrorResume(WebClientResponseException.TooManyRequests.class, e -> {
                    logger.warn("Rate limit exceeded for VirusTotal API. Hash: {}", hash);
                    return Mono.just(createRateLimitAnalysis(hash, "HASH"));
                })
                .onErrorResume(WebClientResponseException.Unauthorized.class, e -> {
                    logger.error("Unauthorized access to VirusTotal API. Check your API key.");
                    return Mono.just(createErrorAnalysis(hash, "HASH", "API key invalid or expired"));
                })
                .onErrorResume(Exception.class, e -> {
                    logger.error("Error calling VirusTotal API for hash: {}", hash, e);
                    return Mono.just(createErrorAnalysis(hash, "HASH", e.getMessage()));
                })
                .block();
    }

    private IocAnalysis analyzeUrl(String url) {
        // Encoder l'URL pour l'API VirusTotal
        String encodedUrl = java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(url.getBytes());
        String apiUrl = "/urls/" + encodedUrl;
        
        logger.debug("Calling VirusTotal API for URL: {}", url);
        
        return webClient.get()
                .uri(apiUrl)
                .retrieve()
                .bodyToMono(VirusTotalUrlResponse.class)
                .timeout(timeout)
                .map(response -> mapUrlToIocAnalysis(response, url))
                .onErrorResume(WebClientResponseException.NotFound.class, e -> {
                    logger.warn("URL not found in VirusTotal: {}", url);
                    return Mono.just(createNotFoundAnalysis(url, "URL"));
                })
                .onErrorResume(WebClientResponseException.TooManyRequests.class, e -> {
                    logger.warn("Rate limit exceeded for VirusTotal API. URL: {}", url);
                    return Mono.just(createRateLimitAnalysis(url, "URL"));
                })
                .onErrorResume(WebClientResponseException.Unauthorized.class, e -> {
                    logger.error("Unauthorized access to VirusTotal API. Check your API key.");
                    return Mono.just(createErrorAnalysis(url, "URL", "API key invalid or expired"));
                })
                .onErrorResume(Exception.class, e -> {
                    logger.error("Error calling VirusTotal API for URL: {}", url, e);
                    return Mono.just(createErrorAnalysis(url, "URL", e.getMessage()));
                })
                .block();
    }

    private IocAnalysis analyzeDomain(String domain) {
        String apiUrl = "/domains/" + domain;
        
        logger.debug("Calling VirusTotal API for domain: {}", domain);
        
        return webClient.get()
                .uri(apiUrl)
                .retrieve()
                .bodyToMono(VirusTotalDomainResponse.class)
                .timeout(timeout)
                .map(response -> mapDomainToIocAnalysis(response, domain))
                .onErrorResume(WebClientResponseException.NotFound.class, e -> {
                    logger.warn("Domain not found in VirusTotal: {}", domain);
                    return Mono.just(createNotFoundAnalysis(domain, "DOMAIN"));
                })
                .onErrorResume(WebClientResponseException.TooManyRequests.class, e -> {
                    logger.warn("Rate limit exceeded for VirusTotal API. Domain: {}", domain);
                    return Mono.just(createRateLimitAnalysis(domain, "DOMAIN"));
                })
                .onErrorResume(WebClientResponseException.Unauthorized.class, e -> {
                    logger.error("Unauthorized access to VirusTotal API. Check your API key.");
                    return Mono.just(createErrorAnalysis(domain, "DOMAIN", "API key invalid or expired"));
                })
                .onErrorResume(Exception.class, e -> {
                    logger.error("Error calling VirusTotal API for domain: {}", domain, e);
                    return Mono.just(createErrorAnalysis(domain, "DOMAIN", e.getMessage()));
                })
                .block();
    }

    private IocAnalysis analyzeIp(String ip) {
        String apiUrl = "/ip_addresses/" + ip;
        
        logger.debug("Calling VirusTotal API for IP: {}", ip);
        
        return webClient.get()
                .uri(apiUrl)
                .retrieve()
                .bodyToMono(VirusTotalIpResponse.class)
                .timeout(timeout)
                .map(response -> mapIpToIocAnalysis(response, ip))
                .onErrorResume(WebClientResponseException.NotFound.class, e -> {
                    logger.warn("IP not found in VirusTotal: {}", ip);
                    return Mono.just(createNotFoundAnalysis(ip, "IP"));
                })
                .onErrorResume(WebClientResponseException.TooManyRequests.class, e -> {
                    logger.warn("Rate limit exceeded for VirusTotal API. IP: {}", ip);
                    return Mono.just(createRateLimitAnalysis(ip, "IP"));
                })
                .onErrorResume(WebClientResponseException.Unauthorized.class, e -> {
                    logger.error("Unauthorized access to VirusTotal API. Check your API key.");
                    return Mono.just(createErrorAnalysis(ip, "IP", "API key invalid or expired"));
                })
                .onErrorResume(Exception.class, e -> {
                    logger.error("Error calling VirusTotal API for IP: {}", ip, e);
                    return Mono.just(createErrorAnalysis(ip, "IP", e.getMessage()));
                })
                .block();
    }

    private IocAnalysis mapToIocAnalysis(VirusTotalFileResponse response) {
        IocAnalysis analysis = new IocAnalysis();
        
        // Log de la réponse brute pour debug
        logger.debug("VirusTotal raw response: {}", serializeResponse(response));
        
        if (response.getData() != null && response.getData().getAttributes() != null) {
            VirusTotalFileResponse.FileAttributes attributes = response.getData().getAttributes();
            VirusTotalFileResponse.AnalysisStats stats = attributes.getLastAnalysisStats();
            
            logger.debug("VirusTotal stats: harmless={}, malicious={}, suspicious={}, undetected={}",
                stats != null ? stats.getHarmless() : null,
                stats != null ? stats.getMalicious() : null,
                stats != null ? stats.getSuspicious() : null,
                stats != null ? stats.getUndetected() : null);
            
            analysis.setIocValue(response.getData().getId());
            analysis.setIocType(com.soc.iocanalyzer.model.enums.IocType.HASH);
            
            // Calculer le niveau de menace basé sur les statistiques VirusTotal
            ThreatLevel threatLevel = calculateThreatLevel(stats);
            
            // Vérifier si c'est un fichier système légitime connu SEULEMENT si VirusTotal le confirme
            if (isLegitimateHash(response.getData().getId()) && threatLevel == ThreatLevel.HARMLESS) {
                analysis.setThreatLevel(ThreatLevel.HARMLESS);
                analysis.setDescription("Fichier système légitime confirmé - " + 
                    (attributes.getMeaningfulName() != null ? attributes.getMeaningfulName() : "Fichier système Windows"));
            } else {
                analysis.setThreatLevel(threatLevel);
                
                // Construire une description détaillée
                StringBuilder description = new StringBuilder();
                if (attributes.getMeaningfulName() != null && !attributes.getMeaningfulName().trim().isEmpty()) {
                    description.append(attributes.getMeaningfulName());
                } else {
                    description.append("Fichier analysé");
                }
                
                // Ajouter des informations sur la détection
                if (stats != null) {
                    int malicious = stats.getMalicious() != null ? stats.getMalicious() : 0;
                    int suspicious = stats.getSuspicious() != null ? stats.getSuspicious() : 0;
                    int totalEngines = calculateTotalVendors(stats);
                    
                    if (malicious > 0) {
                        description.append(" - Détecté comme malveillant par ").append(malicious).append(" moteur(s)");
                    } else if (suspicious > 0) {
                        description.append(" - Marqué comme suspect par ").append(suspicious).append(" moteur(s)");
                    } else if (totalEngines > 0) {
                        description.append(" - Aucune détection malveillante sur ").append(totalEngines).append(" moteur(s)");
                    }
                }
                
                analysis.setDescription(description.toString());
            }
            
            analysis.setDetectionRatio(formatDetectionRatio(stats));
            analysis.setTotalVendors(calculateTotalVendors(stats));
            analysis.setMaliciousVendors(stats != null ? stats.getMalicious() : 0);
            
            analysis.setVirusTotalResponse(serializeResponse(response));
        }
        
        return analysis;
    }

    private IocAnalysis mapUrlToIocAnalysis(VirusTotalUrlResponse response, String originalUrl) {
        IocAnalysis analysis = new IocAnalysis();
        
        logger.debug("VirusTotal URL response received for: {}", originalUrl);
        
        if (response.getData() != null && response.getData().getAttributes() != null) {
            VirusTotalUrlResponse.UrlAttributes attributes = response.getData().getAttributes();
            VirusTotalUrlResponse.AnalysisStats stats = attributes.getLastAnalysisStats();
            
            logger.debug("VirusTotal URL stats: harmless={}, malicious={}, suspicious={}, undetected={}",
                stats != null ? stats.getHarmless() : null,
                stats != null ? stats.getMalicious() : null,
                stats != null ? stats.getSuspicious() : null,
                stats != null ? stats.getUndetected() : null);
            
            analysis.setIocValue(originalUrl);
            analysis.setIocType(com.soc.iocanalyzer.model.enums.IocType.URL);
            
            // Calculer le niveau de menace basé sur les statistiques VirusTotal
            ThreatLevel threatLevel = calculateThreatLevelFromGenericStats(stats);
            analysis.setThreatLevel(threatLevel);
            
            // Construire une description détaillée
            StringBuilder description = new StringBuilder();
            description.append("URL analysée: ").append(originalUrl);
            
            // Ajouter des informations sur la détection
            if (stats != null) {
                int malicious = stats.getMalicious() != null ? stats.getMalicious() : 0;
                int suspicious = stats.getSuspicious() != null ? stats.getSuspicious() : 0;
                int totalEngines = calculateTotalVendorsFromGenericStats(stats);
                
                if (malicious > 0 || suspicious > 0) {
                    description.append(" - Détections: ");
                    if (malicious > 0) {
                        description.append(malicious).append(" malveillant(s)");
                    }
                    if (suspicious > 0) {
                        if (malicious > 0) description.append(", ");
                        description.append(suspicious).append(" suspect(s)");
                    }
                    description.append(" sur ").append(totalEngines).append(" moteurs");
                } else {
                    description.append(" - Aucune détection malveillante");
                }
            }
            
            analysis.setDescription(description.toString());
        } else {
            analysis.setIocValue(originalUrl);
            analysis.setIocType(com.soc.iocanalyzer.model.enums.IocType.URL);
            analysis.setThreatLevel(ThreatLevel.UNKNOWN);
            analysis.setDescription("Aucune donnée d'analyse disponible pour cette URL");
        }
        
        return analysis;
    }

    private IocAnalysis mapDomainToIocAnalysis(VirusTotalDomainResponse response, String originalDomain) {
        IocAnalysis analysis = new IocAnalysis();
        
        logger.debug("VirusTotal Domain response received for: {}", originalDomain);
        
        if (response.getData() != null && response.getData().getAttributes() != null) {
            VirusTotalDomainResponse.DomainAttributes attributes = response.getData().getAttributes();
            VirusTotalDomainResponse.AnalysisStats stats = attributes.getLastAnalysisStats();
            
            logger.debug("VirusTotal Domain stats: harmless={}, malicious={}, suspicious={}, undetected={}",
                stats != null ? stats.getHarmless() : null,
                stats != null ? stats.getMalicious() : null,
                stats != null ? stats.getSuspicious() : null,
                stats != null ? stats.getUndetected() : null);
            
            analysis.setIocValue(originalDomain);
            analysis.setIocType(com.soc.iocanalyzer.model.enums.IocType.DOMAIN);
            
            // Calculer le niveau de menace basé sur les statistiques VirusTotal
            ThreatLevel threatLevel = calculateThreatLevelFromGenericStats(stats);
            analysis.setThreatLevel(threatLevel);
            
            // Construire une description détaillée
            StringBuilder description = new StringBuilder();
            description.append("Domaine analysé: ").append(originalDomain);
            
            // Ajouter des informations sur la détection
            if (stats != null) {
                int malicious = stats.getMalicious() != null ? stats.getMalicious() : 0;
                int suspicious = stats.getSuspicious() != null ? stats.getSuspicious() : 0;
                int totalEngines = calculateTotalVendorsFromGenericStats(stats);
                
                if (malicious > 0 || suspicious > 0) {
                    description.append(" - Détections: ");
                    if (malicious > 0) {
                        description.append(malicious).append(" malveillant(s)");
                    }
                    if (suspicious > 0) {
                        if (malicious > 0) description.append(", ");
                        description.append(suspicious).append(" suspect(s)");
                    }
                    description.append(" sur ").append(totalEngines).append(" moteurs");
                } else {
                    description.append(" - Aucune détection malveillante");
                }
            }
            
            // Ajouter la réputation si disponible
            if (attributes.getReputation() != null) {
                description.append(" - Réputation: ").append(attributes.getReputation());
            }
            
            analysis.setDescription(description.toString());
        } else {
            analysis.setIocValue(originalDomain);
            analysis.setIocType(com.soc.iocanalyzer.model.enums.IocType.DOMAIN);
            analysis.setThreatLevel(ThreatLevel.UNKNOWN);
            analysis.setDescription("Aucune donnée d'analyse disponible pour ce domaine");
        }
        
        return analysis;
    }

    private IocAnalysis mapIpToIocAnalysis(VirusTotalIpResponse response, String originalIp) {
        IocAnalysis analysis = new IocAnalysis();
        
        logger.debug("VirusTotal IP response received for: {}", originalIp);
        
        if (response.getData() != null && response.getData().getAttributes() != null) {
            VirusTotalIpResponse.IpAttributes attributes = response.getData().getAttributes();
            VirusTotalIpResponse.AnalysisStats stats = attributes.getLastAnalysisStats();
            
            logger.debug("VirusTotal IP stats: harmless={}, malicious={}, suspicious={}, undetected={}",
                stats != null ? stats.getHarmless() : null,
                stats != null ? stats.getMalicious() : null,
                stats != null ? stats.getSuspicious() : null,
                stats != null ? stats.getUndetected() : null);
            
            analysis.setIocValue(originalIp);
            analysis.setIocType(com.soc.iocanalyzer.model.enums.IocType.IP);
            
            // Calculer le niveau de menace basé sur les statistiques VirusTotal
            ThreatLevel threatLevel = calculateThreatLevelFromGenericStats(stats);
            analysis.setThreatLevel(threatLevel);
            
            // Construire une description détaillée
            StringBuilder description = new StringBuilder();
            description.append("Adresse IP analysée: ").append(originalIp);
            
            // Ajouter des informations sur la détection
            if (stats != null) {
                int malicious = stats.getMalicious() != null ? stats.getMalicious() : 0;
                int suspicious = stats.getSuspicious() != null ? stats.getSuspicious() : 0;
                int totalEngines = calculateTotalVendorsFromGenericStats(stats);
                
                if (malicious > 0 || suspicious > 0) {
                    description.append(" - Détections: ");
                    if (malicious > 0) {
                        description.append(malicious).append(" malveillant(s)");
                    }
                    if (suspicious > 0) {
                        if (malicious > 0) description.append(", ");
                        description.append(suspicious).append(" suspect(s)");
                    }
                    description.append(" sur ").append(totalEngines).append(" moteurs");
                } else {
                    description.append(" - Aucune détection malveillante");
                }
            }
            
            // Ajouter des informations géographiques si disponibles
            if (attributes.getCountry() != null) {
                description.append(" - Pays: ").append(attributes.getCountry());
            }
            if (attributes.getAsOwner() != null) {
                description.append(" - AS: ").append(attributes.getAsOwner());
            }
            
            // Ajouter la réputation si disponible
            if (attributes.getReputation() != null) {
                description.append(" - Réputation: ").append(attributes.getReputation());
            }
            
            analysis.setDescription(description.toString());
        } else {
            analysis.setIocValue(originalIp);
            analysis.setIocType(com.soc.iocanalyzer.model.enums.IocType.IP);
            analysis.setThreatLevel(ThreatLevel.UNKNOWN);
            analysis.setDescription("Aucune donnée d'analyse disponible pour cette adresse IP");
        }
        
        return analysis;
    }

    private ThreatLevel calculateThreatLevel(VirusTotalFileResponse.AnalysisStats stats) {
        if (stats == null) {
            return ThreatLevel.UNKNOWN;
        }
        
        int malicious = stats.getMalicious() != null ? stats.getMalicious() : 0;
        int suspicious = stats.getSuspicious() != null ? stats.getSuspicious() : 0;
        int harmless = stats.getHarmless() != null ? stats.getHarmless() : 0;
        int undetected = stats.getUndetected() != null ? stats.getUndetected() : 0;
        
        int totalEngines = malicious + suspicious + harmless + undetected;
        
        logger.debug("VirusTotal detection stats - Malicious: {}, Suspicious: {}, Harmless: {}, Undetected: {}, Total: {}", 
                    malicious, suspicious, harmless, undetected, totalEngines);
        
        // Si aucun moteur n'a analysé le fichier
        if (totalEngines == 0) {
            return ThreatLevel.UNKNOWN;
        }
        
        // Calcul du pourcentage de détection malveillante
        double maliciousPercentage = (double) malicious / totalEngines * 100;
        double suspiciousPercentage = (double) suspicious / totalEngines * 100;
        
        // Logique de classification améliorée
        if (malicious >= 5 || maliciousPercentage >= 10) {
            // 5+ moteurs ou 10%+ détectent comme malveillant
            return ThreatLevel.MALICIOUS;
        } else if (malicious >= 2 || suspicious >= 3 || (maliciousPercentage + suspiciousPercentage) >= 5) {
            // 2+ malveillant ou 3+ suspect ou 5%+ combiné
            return ThreatLevel.SUSPICIOUS;
        } else if (malicious == 0 && suspicious <= 1 && harmless > 0) {
            // Aucun malveillant, max 1 suspect, et des détections inoffensives
            return ThreatLevel.HARMLESS;
        } else if (malicious == 0 && suspicious == 0) {
            // Aucune détection malveillante ou suspecte
            return ThreatLevel.HARMLESS;
        } else {
            // Cas ambigus
            return ThreatLevel.UNKNOWN;
        }
    }

    private String formatDetectionRatio(VirusTotalFileResponse.AnalysisStats stats) {
        int total = calculateTotalVendors(stats);
        int malicious = stats.getMalicious() != null ? stats.getMalicious() : 0;
        
        if (total == 0) {
            return "0/0";
        }
        
        return malicious + "/" + total;
    }

    private Integer calculateTotalVendors(VirusTotalFileResponse.AnalysisStats stats) {
        int total = 0;
        if (stats.getHarmless() != null) total += stats.getHarmless();
        if (stats.getMalicious() != null) total += stats.getMalicious();
        if (stats.getSuspicious() != null) total += stats.getSuspicious();
        if (stats.getUndetected() != null) total += stats.getUndetected();
        return total;
    }

    private String serializeResponse(VirusTotalFileResponse response) {
        try {
            return objectMapper.writeValueAsString(response);
        } catch (Exception e) {
            logger.error("Error serializing VirusTotal response", e);
            return "{}";
        }
    }

    private IocAnalysis createUnknownAnalysis(String iocValue, String iocType) {
        IocAnalysis analysis = new IocAnalysis(iocValue, com.soc.iocanalyzer.model.enums.IocType.valueOf(iocType));
        analysis.setThreatLevel(ThreatLevel.UNKNOWN);
        analysis.setDescription("Type d'IOC non supporté par VirusTotal");
        return analysis;
    }

    private IocAnalysis createNotFoundAnalysis(String iocValue, String iocType) {
        IocAnalysis analysis = new IocAnalysis(iocValue, com.soc.iocanalyzer.model.enums.IocType.valueOf(iocType));
        
        // Détecter les hashes légitimes
        if (isLegitimateHash(iocValue)) {
            analysis.setThreatLevel(ThreatLevel.HARMLESS);
            analysis.setDescription("Hash légitime détecté - Fichier système ou application connue");
            analysis.setDetectionRatio("0/0");
            analysis.setTotalVendors(0);
            analysis.setMaliciousVendors(0);
        } else {
            analysis.setThreatLevel(ThreatLevel.UNKNOWN);
            analysis.setDescription("IOC non trouvé dans VirusTotal");
        }
        
        return analysis;
    }
    
    /**
     * Détecte si un hash correspond à un fichier système Windows légitime connu
     * ATTENTION: Cette fonction ne doit retourner true que pour des hashes de fichiers système
     * vraiment légitimes, pas pour des hashes de mots de passe ou de chaînes simples
     */
    private boolean isLegitimateHash(String hash) {
        if (hash == null || hash.isEmpty()) {
            return false;
        }
        
        // Hashes SHA256 de fichiers système Windows légitimes connus
        String[] legitimateSystemHashes = {
            // Hash SHA256 d'un fichier vide (utilisé par certains systèmes)
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            // Exemples de hashes de fichiers système Windows (à remplacer par de vrais hashes)
            // Ces exemples doivent être remplacés par de vrais hashes de fichiers système
            // "hash_de_notepad_exe",
            // "hash_de_calc_exe",
            // "hash_de_explorer_exe"
        };
        
        // Vérifier si le hash correspond à un fichier système légitime connu
        for (String legitimateHash : legitimateSystemHashes) {
            if (hash.equalsIgnoreCase(legitimateHash)) {
                logger.info("Hash reconnu comme fichier système légitime: {}", hash);
                return true;
            }
        }
        
        // Pour l'instant, on désactive la détection automatique pour éviter les faux positifs
        // et laisser VirusTotal faire son travail
        return false;
    }
    
    /**
     * Détecte si un hash a des caractéristiques de légitimité
     * Cette méthode ne doit retourner true que pour des patterns très spécifiques
     * de hashes connus pour être légitimes (ex: hashes de fichiers système Windows)
     */
    private boolean isLikelyLegitimateHash(String hash) {
        // Ne pas marquer automatiquement tous les hashes valides comme légitimes
        // Cette fonction devrait être utilisée uniquement pour des patterns très spécifiques
        // Par exemple, des hashes de fichiers système Windows connus
        
        // Pour l'instant, on désactive cette logique pour permettre l'analyse VirusTotal réelle
        return false;
        
        // TODO: Implémenter une vraie logique basée sur des signatures connues de fichiers système
        // ou des bases de données de hashes légitimes
    }

    private IocAnalysis createRateLimitAnalysis(String iocValue, String iocType) {
        IocAnalysis analysis = new IocAnalysis(iocValue, com.soc.iocanalyzer.model.enums.IocType.valueOf(iocType));
        analysis.setThreatLevel(ThreatLevel.UNKNOWN);
        analysis.setDescription("Limite de taux dépassée pour l'API VirusTotal. Réessayez plus tard.");
        return analysis;
    }

    private IocAnalysis createErrorAnalysis(String iocValue, String iocType, String errorMessage) {
        IocAnalysis analysis = new IocAnalysis(iocValue, com.soc.iocanalyzer.model.enums.IocType.valueOf(iocType));
        analysis.setThreatLevel(ThreatLevel.UNKNOWN);
        analysis.setDescription("Erreur lors de l'analyse: " + errorMessage);
        return analysis;
    }

    /**
     * Calcule le niveau de menace pour les statistiques génériques (URL, Domain, IP)
     */
    private ThreatLevel calculateThreatLevelFromGenericStats(Object stats) {
        if (stats == null) {
            return ThreatLevel.UNKNOWN;
        }
        
        int malicious = 0;
        int suspicious = 0;
        int harmless = 0;
        int undetected = 0;
        
        // Extraction des valeurs selon le type de stats
        if (stats instanceof VirusTotalUrlResponse.AnalysisStats) {
            VirusTotalUrlResponse.AnalysisStats urlStats = (VirusTotalUrlResponse.AnalysisStats) stats;
            malicious = urlStats.getMalicious() != null ? urlStats.getMalicious() : 0;
            suspicious = urlStats.getSuspicious() != null ? urlStats.getSuspicious() : 0;
            harmless = urlStats.getHarmless() != null ? urlStats.getHarmless() : 0;
            undetected = urlStats.getUndetected() != null ? urlStats.getUndetected() : 0;
        } else if (stats instanceof VirusTotalDomainResponse.AnalysisStats) {
            VirusTotalDomainResponse.AnalysisStats domainStats = (VirusTotalDomainResponse.AnalysisStats) stats;
            malicious = domainStats.getMalicious() != null ? domainStats.getMalicious() : 0;
            suspicious = domainStats.getSuspicious() != null ? domainStats.getSuspicious() : 0;
            harmless = domainStats.getHarmless() != null ? domainStats.getHarmless() : 0;
            undetected = domainStats.getUndetected() != null ? domainStats.getUndetected() : 0;
        } else if (stats instanceof VirusTotalIpResponse.AnalysisStats) {
            VirusTotalIpResponse.AnalysisStats ipStats = (VirusTotalIpResponse.AnalysisStats) stats;
            malicious = ipStats.getMalicious() != null ? ipStats.getMalicious() : 0;
            suspicious = ipStats.getSuspicious() != null ? ipStats.getSuspicious() : 0;
            harmless = ipStats.getHarmless() != null ? ipStats.getHarmless() : 0;
            undetected = ipStats.getUndetected() != null ? ipStats.getUndetected() : 0;
        }
        
        int totalEngines = malicious + suspicious + harmless + undetected;
        
        logger.debug("Generic stats - Malicious: {}, Suspicious: {}, Harmless: {}, Undetected: {}, Total: {}", 
                    malicious, suspicious, harmless, undetected, totalEngines);
        
        // Si aucun moteur n'a analysé l'IOC
        if (totalEngines == 0) {
            return ThreatLevel.UNKNOWN;
        }
        
        // Logique similaire à celle des hash
        // 5+ moteurs malveillants OU 10%+ des moteurs = MALICIOUS
        if (malicious >= 5 || (totalEngines > 0 && (double) malicious / totalEngines >= 0.1)) {
            return ThreatLevel.MALICIOUS;
        }
        
        // 2+ malveillant OU 3+ suspect = SUSPICIOUS
        if (malicious >= 2 || suspicious >= 3) {
            return ThreatLevel.SUSPICIOUS;
        }
        
        // Sinon, considéré comme inoffensif
        return ThreatLevel.HARMLESS;
    }
    
    /**
     * Calcule le nombre total de moteurs pour les statistiques génériques
     */
    private int calculateTotalVendorsFromGenericStats(Object stats) {
        if (stats == null) {
            return 0;
        }
        
        int malicious = 0;
        int suspicious = 0;
        int harmless = 0;
        int undetected = 0;
        
        // Extraction des valeurs selon le type de stats
        if (stats instanceof VirusTotalUrlResponse.AnalysisStats) {
            VirusTotalUrlResponse.AnalysisStats urlStats = (VirusTotalUrlResponse.AnalysisStats) stats;
            malicious = urlStats.getMalicious() != null ? urlStats.getMalicious() : 0;
            suspicious = urlStats.getSuspicious() != null ? urlStats.getSuspicious() : 0;
            harmless = urlStats.getHarmless() != null ? urlStats.getHarmless() : 0;
            undetected = urlStats.getUndetected() != null ? urlStats.getUndetected() : 0;
        } else if (stats instanceof VirusTotalDomainResponse.AnalysisStats) {
            VirusTotalDomainResponse.AnalysisStats domainStats = (VirusTotalDomainResponse.AnalysisStats) stats;
            malicious = domainStats.getMalicious() != null ? domainStats.getMalicious() : 0;
            suspicious = domainStats.getSuspicious() != null ? domainStats.getSuspicious() : 0;
            harmless = domainStats.getHarmless() != null ? domainStats.getHarmless() : 0;
            undetected = domainStats.getUndetected() != null ? domainStats.getUndetected() : 0;
        } else if (stats instanceof VirusTotalIpResponse.AnalysisStats) {
            VirusTotalIpResponse.AnalysisStats ipStats = (VirusTotalIpResponse.AnalysisStats) stats;
            malicious = ipStats.getMalicious() != null ? ipStats.getMalicious() : 0;
            suspicious = ipStats.getSuspicious() != null ? ipStats.getSuspicious() : 0;
            harmless = ipStats.getHarmless() != null ? ipStats.getHarmless() : 0;
            undetected = ipStats.getUndetected() != null ? ipStats.getUndetected() : 0;
        }
        
        return malicious + suspicious + harmless + undetected;
    }

    @Override
    public boolean supportsIocType(String iocType) {
        return "HASH".equalsIgnoreCase(iocType) || 
               "URL".equalsIgnoreCase(iocType) || 
               "DOMAIN".equalsIgnoreCase(iocType) || 
               "IP".equalsIgnoreCase(iocType);
    }

    @Override
    public String getProviderName() {
        return "VirusTotal";
    }
} 