
pipeline {
    agent {
        label 'sre-build'
    }

    options {
        timestamps()
        disableConcurrentBuilds()
        skipDefaultCheckout()
        timeout(time: 40, unit: 'MINUTES')
    }

    environment {
        IMAGE_NAME = 'sre-hrms-app'
        REGISTRY = 'localhost:5000'
        TRIVY_IMAGE = 'aquasec/trivy:0.77.0'
    }

    stages {

        // Stage 1: Source Code Checkout
        stage('Checkout') {
            steps {
                deleteDir()

                git branch: 'main',
                    url: 'https://github.com/SangamSRE/hmrs-app.git'
            }
        }

        // Stage 2: Environment Verification
        stage('Environment Verification') {
            steps {
                sh '''
                    java -version
                    mvn -version
                    git --version
                    docker --version
                    docker info
                    python3 --version
                '''
            }
        }

        // Stage 3: Application Compilation
        stage('Compile') {
            steps {
                sh 'mvn -B clean compile'
            }
        }

        // Stage 4: Unit Testing and Code Coverage
        stage('Unit Testing and Code Coverage') {
            steps {
                sh 'mvn -B verify'
            }
        }

        // Stage 5: SonarQube Analysis
        stage('SonarQube Analysis') {
            steps {
                withSonarQubeEnv('SonarQube') {
                    sh '''
                        mvn -B org.sonarsource.scanner.maven:sonar-maven-plugin:sonar \
                          -Dsonar.projectKey=hrms-app \
                          -Dsonar.projectName=hrms-app
                    '''
                }
            }
        }

        // Stage 6: SonarQube Quality Gate
        stage('Quality Gate') {
            steps {
                timeout(time: 5, unit: 'MINUTES') {
                    waitForQualityGate abortPipeline: true
                }
            }
        }

        // Stage 7: Application Package Verification
        stage('Verify Application Package') {
            steps {
                sh 'ls -lh target/*.jar'
            }
        }

        // Stage 8: Docker Image Build
        stage('Docker Image Build') {
            steps {
                sh '''
                    docker build \
                      -t ${IMAGE_NAME}:${BUILD_NUMBER} .
                '''
            }
        }

        // Stage 9: Docker Image Verification
        stage('Verify Docker Image') {
            steps {
                sh '''
                    docker image inspect \
                      ${IMAGE_NAME}:${BUILD_NUMBER}
                '''
            }
        }

        // Stage 10: Trivy Database Freshness
        stage('Trivy Database Freshness') {
            steps {
                sh '''
                    docker run --rm \
                      --entrypoint cat \
                      -v sre-trivy-cache:/root/.cache/trivy:ro \
                      ${TRIVY_IMAGE} \
                      /root/.cache/trivy/db/metadata.json \
                      > trivy-db-metadata.json

                    docker run --rm \
                      --entrypoint cat \
                      -v sre-trivy-cache:/root/.cache/trivy:ro \
                      ${TRIVY_IMAGE} \
                      /root/.cache/trivy/java-db/metadata.json \
                      > trivy-java-db-metadata.json

python3 - <<'PY'
import json
from datetime import datetime, timezone

now = datetime.now(timezone.utc)

databases = {
    "Vulnerability DB": "trivy-db-metadata.json",
    "Java DB": "trivy-java-db-metadata.json"
}

for name, filename in databases.items():
    with open(filename) as f:
        metadata = json.load(f)

    expiry = datetime.fromisoformat(
        metadata["NextUpdate"].replace("Z", "+00:00")
    )

    print(f"{name}:")
    print(f"  Current time: {now}")
    print(f"  Next update: {expiry}")

    if now >= expiry:
        raise SystemExit(f"ERROR: {name} is outdated")

    print("  Status: FRESH")

print("SUCCESS: Both Trivy databases are fresh")
PY
                '''
            }
        }

        // Stage 11: Trivy Security Report
        stage('Trivy Security Scan') {
            steps {
                sh '''
                    docker run --rm \
                      -v /var/run/docker.sock:/var/run/docker.sock \
                      -v sre-trivy-cache:/root/.cache/trivy \
                      ${TRIVY_IMAGE} image \
                      --scanners vuln \
                      --skip-db-update \
                      --skip-java-db-update \
                      --timeout 15m \
                      --format json \
                      --exit-code 0 \
                      ${IMAGE_NAME}:${BUILD_NUMBER} \
                      > trivy-report.json
                '''
            }
        }

        // Stage 12: Security Quality Gate
        stage('Security Quality Gate') {
            steps {
                sh '''
                    docker run --rm \
                      -v /var/run/docker.sock:/var/run/docker.sock \
                      -v sre-trivy-cache:/root/.cache/trivy \
                      ${TRIVY_IMAGE} image \
                      --scanners vuln \
                      --skip-db-update \
                      --skip-java-db-update \
                      --timeout 15m \
                      --severity HIGH,CRITICAL \
                      --exit-code 1 \
                      ${IMAGE_NAME}:${BUILD_NUMBER}
                '''
            }
        }

        // Stage 13: Docker Image Tagging
        stage('Docker Image Tagging') {
            steps {
                sh '''
                    docker tag \
                      ${IMAGE_NAME}:${BUILD_NUMBER} \
                      ${REGISTRY}/${IMAGE_NAME}:${BUILD_NUMBER}

                    echo "Docker image tagged successfully"
                '''
            }
        }

        // Stage 14: Docker Registry Push
        stage('Docker Registry Push') {
            steps {
                sh '''
                    docker push \
                      ${REGISTRY}/${IMAGE_NAME}:${BUILD_NUMBER}

                    echo "Docker image published successfully"
                '''
            }
        }

        // Stage 15: Published Image Verification
        stage('Verify Published Image') {
            steps {
                sh '''
                    LOCAL_ID=$(docker image inspect \
                      --format '{{.Id}}' \
                      ${IMAGE_NAME}:${BUILD_NUMBER})

                    docker pull \
                      ${REGISTRY}/${IMAGE_NAME}:${BUILD_NUMBER}

                    REGISTRY_ID=$(docker image inspect \
                      --format '{{.Id}}' \
                      ${REGISTRY}/${IMAGE_NAME}:${BUILD_NUMBER})

                    echo "Local image ID: ${LOCAL_ID}"
                    echo "Registry image ID: ${REGISTRY_ID}"

                    if [ "$LOCAL_ID" != "$REGISTRY_ID" ]; then
                        echo "ERROR: Image ID mismatch"
                        exit 1
                    fi

                    echo "Registry image verified successfully"
                '''
            }
        }
    }

    // Post-Build Actions
    post {

        always {
            junit testResults: 'target/surefire-reports/*.xml',
                  allowEmptyResults: true

            archiveArtifacts artifacts: 'target/*.jar',
                             allowEmptyArchive: true,
                             fingerprint: true

            archiveArtifacts artifacts: 'trivy-report.json',
                             allowEmptyArchive: true

            archiveArtifacts artifacts: 'trivy-*-metadata.json',
                             allowEmptyArchive: true

            archiveArtifacts artifacts: 'target/site/jacoco/**',
                             allowEmptyArchive: true
        }

        success {
            echo 'HRMS application build successful'
            echo "Published image: ${REGISTRY}/${IMAGE_NAME}:${BUILD_NUMBER}"
        }

        failure {
            echo 'HRMS application build failed.'
            echo 'Review console output and archived reports.'
        }

        aborted {
            echo 'HRMS application build aborted.'
        }
    }
}

