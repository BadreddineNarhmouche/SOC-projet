package com.soc.iocanalyzer.dto;

import com.soc.iocanalyzer.model.enums.IocType;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;

public class IocLookupRequest {

    @NotBlank(message = "La valeur IOC ne peut pas être vide")
    private String iocValue;

    @NotNull(message = "Le type IOC ne peut pas être null")
    private IocType iocType;

    // Constructeurs
    public IocLookupRequest() {}

    public IocLookupRequest(String iocValue, IocType iocType) {
        this.iocValue = iocValue;
        this.iocType = iocType;
    }

    // Getters et Setters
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
} 