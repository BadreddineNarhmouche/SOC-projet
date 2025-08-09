package com.soc.iocanalyzer.dto;

import com.soc.iocanalyzer.model.enums.IocType;
import com.soc.iocanalyzer.model.enums.ThreatLevel;
import com.fasterxml.jackson.annotation.JsonFormat;

import java.time.LocalDateTime;

public class IocAnalysisResponse {

    private Long id;
    private String iocValue;
    private IocType iocType;
    private ThreatLevel threatLevel;
    private String detectionRatio;
    private Integer totalVendors;
    private Integer maliciousVendors;
    private String description;
    private String analyzedBy;
    
    @JsonFormat(pattern = "yyyy-MM-dd HH:mm:ss")
    private LocalDateTime createdAt;
    
    @JsonFormat(pattern = "yyyy-MM-dd HH:mm:ss")
    private LocalDateTime updatedAt;

    // Constructeurs
    public IocAnalysisResponse() {}

    public IocAnalysisResponse(Long id, String iocValue, IocType iocType, ThreatLevel threatLevel,
                              String detectionRatio, Integer totalVendors, Integer maliciousVendors,
                              String description, String analyzedBy, LocalDateTime createdAt, LocalDateTime updatedAt) {
        this.id = id;
        this.iocValue = iocValue;
        this.iocType = iocType;
        this.threatLevel = threatLevel;
        this.detectionRatio = detectionRatio;
        this.totalVendors = totalVendors;
        this.maliciousVendors = maliciousVendors;
        this.description = description;
        this.analyzedBy = analyzedBy;
        this.createdAt = createdAt;
        this.updatedAt = updatedAt;
    }

    // Getters et Setters
    public Long getId() {
        return id;
    }

    public void setId(Long id) {
        this.id = id;
    }

    public String getIocValue() {
        return iocValue;
    }

    public void setIocValue(String iocValue) {
        this.iocValue = iocValue;
    }

    public IocType getIocType() {
        return iocType;
    }

    public void setIocType(IocType iocType) {
        this.iocType = iocType;
    }

    public ThreatLevel getThreatLevel() {
        return threatLevel;
    }

    public void setThreatLevel(ThreatLevel threatLevel) {
        this.threatLevel = threatLevel;
    }

    public String getDetectionRatio() {
        return detectionRatio;
    }

    public void setDetectionRatio(String detectionRatio) {
        this.detectionRatio = detectionRatio;
    }

    public Integer getTotalVendors() {
        return totalVendors;
    }

    public void setTotalVendors(Integer totalVendors) {
        this.totalVendors = totalVendors;
    }

    public Integer getMaliciousVendors() {
        return maliciousVendors;
    }

    public void setMaliciousVendors(Integer maliciousVendors) {
        this.maliciousVendors = maliciousVendors;
    }

    public String getDescription() {
        return description;
    }

    public void setDescription(String description) {
        this.description = description;
    }

    public String getAnalyzedBy() {
        return analyzedBy;
    }

    public void setAnalyzedBy(String analyzedBy) {
        this.analyzedBy = analyzedBy;
    }

    public LocalDateTime getCreatedAt() {
        return createdAt;
    }

    public void setCreatedAt(LocalDateTime createdAt) {
        this.createdAt = createdAt;
    }

    public LocalDateTime getUpdatedAt() {
        return updatedAt;
    }

    public void setUpdatedAt(LocalDateTime updatedAt) {
        this.updatedAt = updatedAt;
    }
} 