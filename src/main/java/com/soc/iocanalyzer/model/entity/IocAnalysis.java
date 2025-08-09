package com.soc.iocanalyzer.model.entity;

import com.soc.iocanalyzer.model.enums.IocType;
import com.soc.iocanalyzer.model.enums.ThreatLevel;
import jakarta.persistence.*;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import org.hibernate.annotations.CreationTimestamp;
import org.hibernate.annotations.UpdateTimestamp;

import java.time.LocalDateTime;
import java.util.Map;

@Entity
@Table(name = "ioc_analyses")
public class IocAnalysis {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @NotBlank
    @Column(unique = true, nullable = false)
    private String iocValue;

    @NotNull
    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private IocType iocType;

    @NotNull
    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private ThreatLevel threatLevel;

    @Column(name = "detection_ratio")
    private String detectionRatio;

    @Column(name = "total_vendors")
    private Integer totalVendors;

    @Column(name = "malicious_vendors")
    private Integer maliciousVendors;

    @Column(columnDefinition = "TEXT")
    private String description;

    @Column(name = "virustotal_response", columnDefinition = "TEXT")
    private String virusTotalResponse;

    @Column(name = "analyzed_by")
    private String analyzedBy;

    @CreationTimestamp
    @Column(name = "created_at", nullable = false, updatable = false)
    private LocalDateTime createdAt;

    @UpdateTimestamp
    @Column(name = "updated_at")
    private LocalDateTime updatedAt;

    // Constructeurs
    public IocAnalysis() {}

    public IocAnalysis(String iocValue, IocType iocType) {
        this.iocValue = iocValue;
        this.iocType = iocType;
        this.threatLevel = ThreatLevel.UNKNOWN;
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

    public String getVirusTotalResponse() {
        return virusTotalResponse;
    }

    public void setVirusTotalResponse(String virusTotalResponse) {
        this.virusTotalResponse = virusTotalResponse;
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