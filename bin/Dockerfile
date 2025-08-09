# Utiliser l'image OpenJDK 21
FROM openjdk:21-jdk-slim

# Définir le répertoire de travail
WORKDIR /app

# Copier le fichier JAR de l'application
COPY target/ioc-analyzer-1.0.0.jar app.jar

# Exposer le port 8080
EXPOSE 8080

# Variables d'environnement par défaut
ENV SPRING_PROFILES_ACTIVE=docker
ENV DB_USERNAME=postgres
ENV DB_PASSWORD=password
ENV VIRUSTOTAL_API_KEY=your-api-key-here

# Commande pour démarrer l'application
ENTRYPOINT ["java", "-jar", "app.jar"] 