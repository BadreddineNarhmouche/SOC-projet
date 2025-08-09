package com.soc.iocanalyzer.repository;

import com.soc.iocanalyzer.model.entity.IocAnalysis;
import com.soc.iocanalyzer.model.enums.IocType;
import com.soc.iocanalyzer.model.enums.ThreatLevel;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Optional;

@Repository
public interface IocAnalysisRepository extends JpaRepository<IocAnalysis, Long> {

    /**
     * Trouve une analyse par la valeur de l'IOC
     */
    Optional<IocAnalysis> findByIocValue(String iocValue);

    /**
     * Trouve toutes les analyses par type d'IOC
     */
    List<IocAnalysis> findByIocType(IocType iocType);

    /**
     * Trouve toutes les analyses par niveau de menace
     */
    List<IocAnalysis> findByThreatLevel(ThreatLevel threatLevel);

    /**
     * Trouve toutes les analyses par utilisateur
     */
    List<IocAnalysis> findByAnalyzedBy(String analyzedBy);

    /**
     * Trouve les analyses créées après une date donnée
     */
    List<IocAnalysis> findByCreatedAtAfter(LocalDateTime date);

    /**
     * Trouve les analyses par type et niveau de menace
     */
    List<IocAnalysis> findByIocTypeAndThreatLevel(IocType iocType, ThreatLevel threatLevel);

    /**
     * Compte le nombre d'analyses par niveau de menace
     */
    @Query("SELECT i.threatLevel, COUNT(i) FROM IocAnalysis i GROUP BY i.threatLevel")
    List<Object[]> countByThreatLevel();

    /**
     * Trouve les analyses récentes (dernières 24h)
     */
    @Query("SELECT i FROM IocAnalysis i WHERE i.createdAt >= :since")
    List<IocAnalysis> findRecentAnalyses(@Param("since") LocalDateTime since);

    /**
     * Trouve les analyses avec un ratio de détection élevé
     */
    @Query("SELECT i FROM IocAnalysis i WHERE i.maliciousVendors > 0 AND i.totalVendors > 0 AND (i.maliciousVendors * 100.0 / i.totalVendors) >= :threshold")
    List<IocAnalysis> findHighThreatAnalyses(@Param("threshold") double threshold);

    /**
     * Vérifie si une analyse existe pour une valeur IOC donnée
     */
    boolean existsByIocValue(String iocValue);
} 