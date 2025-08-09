package com.soc.iocanalyzer.model.virustotal;

import com.fasterxml.jackson.annotation.JsonProperty;
import java.util.Map;

public class VirusTotalFileResponse {

    @JsonProperty("data")
    private FileData data;

    public static class FileData {
        @JsonProperty("id")
        private String id;

        @JsonProperty("type")
        private String type;

        @JsonProperty("attributes")
        private FileAttributes attributes;

        // Getters et Setters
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

        public FileAttributes getAttributes() {
            return attributes;
        }

        public void setAttributes(FileAttributes attributes) {
            this.attributes = attributes;
        }
    }

    public static class FileAttributes {
        @JsonProperty("last_analysis_stats")
        private AnalysisStats lastAnalysisStats;

        @JsonProperty("last_analysis_results")
        private Map<String, AnalysisResult> lastAnalysisResults;

        @JsonProperty("meaningful_name")
        private String meaningfulName;

        @JsonProperty("reputation")
        private Integer reputation;

        @JsonProperty("tags")
        private String[] tags;

        // Getters et Setters
        public AnalysisStats getLastAnalysisStats() {
            return lastAnalysisStats;
        }

        public void setLastAnalysisStats(AnalysisStats lastAnalysisStats) {
            this.lastAnalysisStats = lastAnalysisStats;
        }

        public Map<String, AnalysisResult> getLastAnalysisResults() {
            return lastAnalysisResults;
        }

        public void setLastAnalysisResults(Map<String, AnalysisResult> lastAnalysisResults) {
            this.lastAnalysisResults = lastAnalysisResults;
        }

        public String getMeaningfulName() {
            return meaningfulName;
        }

        public void setMeaningfulName(String meaningfulName) {
            this.meaningfulName = meaningfulName;
        }

        public Integer getReputation() {
            return reputation;
        }

        public void setReputation(Integer reputation) {
            this.reputation = reputation;
        }

        public String[] getTags() {
            return tags;
        }

        public void setTags(String[] tags) {
            this.tags = tags;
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

        // Getters et Setters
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
    }

    public static class AnalysisResult {
        @JsonProperty("category")
        private String category;

        @JsonProperty("result")
        private String result;

        @JsonProperty("engine_name")
        private String engineName;

        // Getters et Setters
        public String getCategory() {
            return category;
        }

        public void setCategory(String category) {
            this.category = category;
        }

        public String getResult() {
            return result;
        }

        public void setResult(String result) {
            this.result = result;
        }

        public String getEngineName() {
            return engineName;
        }

        public void setEngineName(String engineName) {
            this.engineName = engineName;
        }
    }

    // Getters et Setters
    public FileData getData() {
        return data;
    }

    public void setData(FileData data) {
        this.data = data;
    }
} 