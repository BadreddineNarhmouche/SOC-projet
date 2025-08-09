package com.soc.iocanalyzer.service;

import com.soc.iocanalyzer.model.entity.IocAnalysis;

public interface ThreatIntelProvider {
    
    /**
     * Analyse un IOC et retourne les résultats enrichis
     * 
     * @param iocValue La valeur de l'IOC à analyser
     * @param iocType Le type d'IOC (HASH, URL, IP, DOMAIN)
     * @return L'analyse enrichie de l'IOC
     */
    IocAnalysis analyzeIoc(String iocValue, String iocType);
    
    /**
     * Vérifie si le fournisseur supporte le type d'IOC donné
     * 
     * @param iocType Le type d'IOC à vérifier
     * @return true si le fournisseur supporte ce type, false sinon
     */
    boolean supportsIocType(String iocType);
    
    /**
     * Retourne le nom du fournisseur
     * 
     * @return Le nom du fournisseur
     */
    String getProviderName();
} 