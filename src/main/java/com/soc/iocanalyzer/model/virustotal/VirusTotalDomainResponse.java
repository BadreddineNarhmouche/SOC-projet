package com.soc.iocanalyzer.model.virustotal;

import com.fasterxml.jackson.annotation.JsonProperty;
import java.util.Map;

public class VirusTotalDomainResponse {

    @JsonProperty("data")
    private DomainData data;

    public DomainData getData() {
        return data;
    }

    public void setData(DomainData data) {
        this.data = data;
    }

    public static class DomainData {
        @JsonProperty("id")
        private String id;

        @JsonProperty("type")
        private String type;

        @JsonProperty("attributes")
        private DomainAttributes attributes;

        public String getId() {
            return id;
        }

        public void setId(String id) {
            this.id = id;
        }

        public String getType() {
            return type;
        }

        public void setType(String type) {
            this.type = type;
        }

        public DomainAttributes getAttributes() {
            return attributes;
        }

        public void setAttributes(DomainAttributes attributes) {
            this.attributes = attributes;
        }
    }

    public static class DomainAttributes {
        @JsonProperty("last_analysis_stats")
        private AnalysisStats lastAnalysisStats;

        @JsonProperty("last_analysis_date")
        private Long lastAnalysisDate;

        @JsonProperty("last_analysis_results")
        private Map<String, AnalysisResult> lastAnalysisResults;

        @JsonProperty("reputation")
        private Integer reputation;

        @JsonProperty("whois")
        private String whois;

        public AnalysisStats getLastAnalysisStats() {
            return lastAnalysisStats;
        }

        public void setLastAnalysisStats(AnalysisStats lastAnalysisStats) {
            this.lastAnalysisStats = lastAnalysisStats;
        }

        public Long getLastAnalysisDate() {
            return lastAnalysisDate;
        }

        public void setLastAnalysisDate(Long lastAnalysisDate) {
            this.lastAnalysisDate = lastAnalysisDate;
        }

        public Map<String, AnalysisResult> getLastAnalysisResults() {
            return lastAnalysisResults;
        }

        public void setLastAnalysisResults(Map<String, AnalysisResult> lastAnalysisResults) {
            this.lastAnalysisResults = lastAnalysisResults;
        }

        public Integer getReputation() {
            return reputation;
        }

        public void setReputation(Integer reputation) {
            this.reputation = reputation;
        }

        public String getWhois() {
            return whois;
        }

        public void setWhois(String whois) {
            this.whois = whois;
        }
    }

    public static class AnalysisStats {
        @JsonProperty("harmless")
        private Integer harmless;

        @JsonProperty("malicious")
        private Integer malicious;

        @JsonProperty("suspicious")
        private Integer suspicious;

        @JsonProperty("undetected")
        private Integer undetected;

        @JsonProperty("timeout")
        private Integer timeout;

        public Integer getHarmless() {
            return harmless;
        }

        public void setHarmless(Integer harmless) {
            this.harmless = harmless;
        }

        public Integer getMalicious() {
            return malicious;
        }

        public void setMalicious(Integer malicious) {
            this.malicious = malicious;
        }

        public Integer getSuspicious() {
            return suspicious;
        }

        public void setSuspicious(Integer suspicious) {
            this.suspicious = suspicious;
        }

        public Integer getUndetected() {
            return undetected;
        }

        public void setUndetected(Integer undetected) {
            this.undetected = undetected;
        }

        public Integer getTimeout() {
            return timeout;
        }

        public void setTimeout(Integer timeout) {
            this.timeout = timeout;
        }
    }

    public static class AnalysisResult {
        @JsonProperty("category")
        private String category;

        @JsonProperty("engine_name")
        private String engineName;

        @JsonProperty("engine_version")
        private String engineVersion;

        @JsonProperty("result")
        private String result;

        @JsonProperty("method")
        private String method;

        public String getCategory() {
            return category;
        }

        public void setCategory(String category) {
            this.category = category;
        }

        public String getEngineName() {
            return engineName;
        }

        public void setEngineName(String engineName) {
            this.engineName = engineName;
        }

        public String getEngineVersion() {
            return engineVersion;
        }

        public void setEngineVersion(String engineVersion) {
            this.engineVersion = engineVersion;
        }

        public String getResult() {
            return result;
        }

        public void setResult(String result) {
            this.result = result;
        }

        public String getMethod() {
            return method;
        }

        public void setMethod(String method) {
            this.method = method;
        }
    }
}
