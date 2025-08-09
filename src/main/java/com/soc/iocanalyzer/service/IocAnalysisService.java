package com.soc.iocanalyzer.service;

import com.soc.iocanalyzer.dto.IocAnalysisResponse;
import com.soc.iocanalyzer.model.entity.IocAnalysis;
import com.soc.iocanalyzer.model.enums.IocType;
import com.soc.iocanalyzer.repository.IocAnalysisRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.cache.annotation.Cacheable;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.stereotype.Service;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Optional;
import java.util.stream.Collectors;

@Service
public class IocAnalysisService {

    private static final Logger logger = LoggerFactory.getLogger(IocAnalysisService.class);

    private final List<ThreatIntelProvider> threatIntelProviders;
    private final IocAnalysisRepository iocAnalysisRepository;

    @Autowired
    public IocAnalysisService(List<ThreatIntelProvider> threatIntelProviders, 
                             IocAnalysisRepository iocAnalysisRepository) {
        this.threatIntelProviders = threatIntelProviders;
        this.iocAnalysisRepository = iocAnalysisRepository;
    }

    /**
     * Analyse un IOC et retourne les résultats enrichis
     */
    public IocAnalysisResponse analyzeIoc(String iocValue, IocType iocType) {
        logger.info("Starting analysis for IOC: {} of type: {}", iocValue, iocType);
        
        // Vérifier si l'analyse existe déjà en cache
        Optional<IocAnalysis> existingAnalysis = iocAnalysisRepository.findByIocValue(iocValue);
        if (existingAnalysis.isPresent()) {
            logger.info("Found existing analysis for IOC: {}", iocValue);
            return mapToResponse(existingAnalysis.get());
        }

        // Trouver un fournisseur compatible
        ThreatIntelProvider provider = findCompatibleProvider(iocType);
        if (provider == null) {
            logger.warn("No compatible provider found for IOC type: {}", iocType);
            IocAnalysis errorAnalysis = createErrorAnalysis(iocValue, iocType, 
                "Aucun fournisseur compatible trouvé pour le type: " + iocType);
            return mapToResponse(errorAnalysis);
        }

        // Analyser l'IOC
        IocAnalysis analysis = provider.analyzeIoc(iocValue, iocType.name());
        
        // Enrichir avec les informations d'audit
        enrichWithAuditInfo(analysis);
        
        // Sauvegarder l'analyse
        IocAnalysis savedAnalysis = iocAnalysisRepository.save(analysis);
        
        logger.info("Analysis completed for IOC: {} with threat level: {}", 
                   iocValue, savedAnalysis.getThreatLevel());
        
        return mapToResponse(savedAnalysis);
    }

    /**
     * Trouve un fournisseur compatible pour le type d'IOC
     */
    private ThreatIntelProvider findCompatibleProvider(IocType iocType) {
        return threatIntelProviders.stream()
                .filter(provider -> provider.supportsIocType(iocType.name()))
                .findFirst()
                .orElse(null);
    }

    /**
     * Enrichit l'analyse avec les informations d'audit
     */
    private void enrichWithAuditInfo(IocAnalysis analysis) {
        Authentication authentication = SecurityContextHolder.getContext().getAuthentication();
        if (authentication != null && authentication.isAuthenticated()) {
            analysis.setAnalyzedBy(authentication.getName());
        } else {
            analysis.setAnalyzedBy("system");
        }
    }

    /**
     * Crée une analyse d'erreur
     */
    private IocAnalysis createErrorAnalysis(String iocValue, IocType iocType, String errorMessage) {
        IocAnalysis analysis = new IocAnalysis(iocValue, iocType);
        analysis.setDescription(errorMessage);
        return analysis;
    }

    /**
     * Mappe une entité IocAnalysis vers un DTO de réponse
     */
    private IocAnalysisResponse mapToResponse(IocAnalysis analysis) {
        return new IocAnalysisResponse(
                analysis.getId(),
                analysis.getIocValue(),
                analysis.getIocType(),
                analysis.getThreatLevel(),
                analysis.getDetectionRatio(),
                analysis.getTotalVendors(),
                analysis.getMaliciousVendors(),
                analysis.getDescription(),
                analysis.getAnalyzedBy(),
                analysis.getCreatedAt(),
                analysis.getUpdatedAt()
        );
    }

    /**
     * Récupère toutes les analyses
     */
    public List<IocAnalysisResponse> getAllAnalyses() {
        return iocAnalysisRepository.findAll().stream()
                .map(this::mapToResponse)
                .collect(Collectors.toList());
    }

    /**
     * Récupère une analyse par ID
     */
    public Optional<IocAnalysisResponse> getAnalysisById(Long id) {
        return iocAnalysisRepository.findById(id)
                .map(this::mapToResponse);
    }

    /**
     * Récupère une analyse par valeur IOC
     */
    public Optional<IocAnalysisResponse> getAnalysisByIocValue(String iocValue) {
        return iocAnalysisRepository.findByIocValue(iocValue)
                .map(this::mapToResponse);
    }

    /**
     * Récupère les analyses par type
     */
    public List<IocAnalysisResponse> getAnalysesByType(IocType iocType) {
        return iocAnalysisRepository.findByIocType(iocType).stream()
                .map(this::mapToResponse)
                .collect(Collectors.toList());
    }

    /**
     * Récupère les analyses par niveau de menace
     */
    public List<IocAnalysisResponse> getAnalysesByThreatLevel(String threatLevel) {
        try {
            com.soc.iocanalyzer.model.enums.ThreatLevel level = 
                com.soc.iocanalyzer.model.enums.ThreatLevel.valueOf(threatLevel.toUpperCase());
            return iocAnalysisRepository.findByThreatLevel(level).stream()
                    .map(this::mapToResponse)
                    .collect(Collectors.toList());
        } catch (IllegalArgumentException e) {
            logger.warn("Invalid threat level: {}", threatLevel);
            return List.of();
        }
    }

    /**
     * Récupère les analyses récentes (dernières 24h)
     */
    public List<IocAnalysisResponse> getRecentAnalyses() {
        LocalDateTime since = LocalDateTime.now().minusHours(24);
        return iocAnalysisRepository.findRecentAnalyses(since).stream()
                .map(this::mapToResponse)
                .collect(Collectors.toList());
    }

    /**
     * Supprime une analyse par ID
     */
    public boolean deleteAnalysis(Long id) {
        if (iocAnalysisRepository.existsById(id)) {
            iocAnalysisRepository.deleteById(id);
            logger.info("Deleted analysis with ID: {}", id);
            return true;
        }
        return false;
    }
} 