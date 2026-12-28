
FROM eclipse-temurin:17-jre-jammy

WORKDIR /app

# Create a non-root application user
RUN groupadd --system appgroup && \
    useradd --system --gid appgroup appuser

# Copy the JAR already built and tested by Maven
COPY --chown=appuser:appgroup \
    target/hrms-0.0.1-SNAPSHOT.jar app.jar

# Run the application as a non-root user
USER appuser

# Application port
EXPOSE 8080

# JVM memory configuration
ENV JAVA_TOOL_OPTIONS="-XX:MaxRAMPercentage=70.0 -XX:+ExitOnOutOfMemoryError"

# Start the application
ENTRYPOINT ["java", "-jar", "/app/app.jar"]



