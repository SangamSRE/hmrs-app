
pipeline {

    agent {
        label 'sre-build'
    }

    options {
        timestamps()
        disableConcurrentBuilds()
        skipDefaultCheckout()
        timeout(time: 60, unit: 'MINUTES')
        buildDiscarder(logRotator(numToKeepStr: '20'))
    }

    parameters {
        booleanParam(
            name: 'PUBLISH_IMAGE',
            defaultValue: false,
            description: 'Publish the verified image to the Docker Registry'
        )
    }

    environment {
        IMAGE_NAME = 'sre-hrms-app'
        REGISTRY = 'localhost:5000'
        TRIVY_IMAGE = 'aquasec/trivy:0.77.0'
        TRIVY_CACHE = 'sre-trivy-cache'
        JAR_FILE = 'target/hrms-0.0.1-SNAPSHOT.jar'
    }

    stages {

        stage('Checkout') {
            steps {
                deleteDir()
                checkout scm

                script {
                    env.IMAGE_TAG = sh(
                        script: 'git rev-parse --short=12 HEAD',
                        returnStdout: true
                    ).trim() + "-${BUILD_NUMBER}"
                }

                sh '''
                    git log -1 --oneline
                    echo "Image tag: $IMAGE_TAG"
                '''
            }
        }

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

        stage('Build, Test and Code Coverage') {
            steps {
                sh 'mvn -B clean verify'
            }
        }

        stage('SonarQube Analysis') {
            steps {
                withSonarQubeEnv('SonarQube') {
                    sh '''
                        mvn -B org.sonarsource.scanner.maven:sonar-maven-plugin:5.9.0.7382:sonar \
                          -Dsonar.projectKey=hrms-app \
                          -Dsonar.projectName=hrms-app
                    '''
                }
            }
        }

        stage('Quality Gate') {
            steps {
                timeout(time: 5, unit: 'MINUTES') {
                    waitForQualityGate abortPipeline: true
                }
            }
        }

        stage('Verify Application Package') {
            steps {
                sh '''
                    test -s "$JAR_FILE"
                    ls -lh "$JAR_FILE"

                    sha256sum "$JAR_FILE" > jar-checksum.txt

                    cat jar-checksum.txt
                '''
            }
        }

        stage('Docker Image Build') {
            steps {
                sh '''
                    docker build \
                      -t "$IMAGE_NAME:$IMAGE_TAG" .
                '''
            }
        }

        stage('Verify Docker Image') {
            steps {
                sh '''
                    IMAGE="$IMAGE_NAME:$IMAGE_TAG"

                    docker image inspect "$IMAGE"

                    IMAGE_USER=$(docker image inspect \
                      --format '{{.Config.User}}' "$IMAGE")

                    echo "Configured image user: $IMAGE_USER"

                    test "$IMAGE_USER" = "appuser"

                    RUNTIME_UID=$(docker run --rm \
                      --entrypoint id "$IMAGE" -u)

                    test "$RUNTIME_UID" -ne 0

                    LOCAL_HASH=$(sha256sum "$JAR_FILE" | awk '{print $1}')

                    IMAGE_HASH=$(docker run --rm \
                      --entrypoint sha256sum \
                      "$IMAGE" /app/app.jar | awk '{print $1}')

                    echo "Local JAR checksum: $LOCAL_HASH"
                    echo "Image JAR checksum: $IMAGE_HASH"

                    if [ "$LOCAL_HASH" != "$IMAGE_HASH" ]; then
                        echo "ERROR: JAR checksum mismatch"
                        exit 1
                    fi

                    echo "SUCCESS: JAR checksum matched"
                    echo "SUCCESS: Non-root user verified"

                    docker image inspect \
                      --format '{{.Id}}' "$IMAGE" > image-id.txt
                '''
            }
        }

        stage('Trivy Security Verification') {

            options {
                lock(resource: 'trivy-db-cache')
            }

            stages {

                stage('Trivy Database Freshness') {
                    steps {
                        sh '''
docker run --rm \
  --entrypoint cat \
  -v "$TRIVY_CACHE":/root/.cache/trivy:ro \
  "$TRIVY_IMAGE" \
  /root/.cache/trivy/db/metadata.json \
  > trivy-db-metadata.json

docker run --rm \
  --entrypoint cat \
  -v "$TRIVY_CACHE":/root/.cache/trivy:ro \
  "$TRIVY_IMAGE" \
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

    print(f"Database: {name}")
    print(f"Current time: {now}")
    print(f"Next update: {expiry}")

    if now >= expiry:
        raise SystemExit(f"ERROR: {name} is outdated")

    print("Status: FRESH")

print("SUCCESS: Both Trivy databases are fresh")
PY
                        '''
                    }
                }

                stage('Trivy Security Scan') {
                    steps {
                        sh '''
                            docker run --rm \
                              -v /var/run/docker.sock:/var/run/docker.sock \
                              -v "$TRIVY_CACHE":/root/.cache/trivy \
                              "$TRIVY_IMAGE" image \
                              --scanners vuln \
                              --skip-db-update \
                              --skip-java-db-update \
                              --timeout 15m \
                              --format json \
                              --exit-code 0 \
                              "$IMAGE_NAME:$IMAGE_TAG" \
                              > trivy-report.json

                            test -s trivy-report.json

                            echo "Trivy JSON report generated"
                        '''
                    }
                }

                stage('Security Quality Gate') {
                    steps {
                        sh '''
python3 - <<'PY'
import json
import os
from collections import Counter

with open("trivy-report.json") as f:
    report = json.load(f)

expected_image = (
    os.environ["IMAGE_NAME"] + ":" + os.environ["IMAGE_TAG"]
)

if report.get("ArtifactName") != expected_image:
    raise SystemExit("ERROR: Unexpected scanned image")

with open("image-id.txt") as f:
    expected_id = f.read().strip()

if report.get("Metadata", {}).get("ImageID") != expected_id:
    raise SystemExit("ERROR: Scanned image ID mismatch")

results = report.get("Results")

if not isinstance(results, list) or not results:
    raise SystemExit("ERROR: Missing Trivy scan results")

classes = {
    result.get("Class") for result in results
}

if not {"os-pkgs", "lang-pkgs"}.issubset(classes):
    raise SystemExit("ERROR: Expected OS or application scan results missing")

counts = Counter()
blocked = []

valid_severities = {
    "UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"
}

for result in results:

    target = result.get("Target", "Unknown target")

    vulnerabilities = result.get("Vulnerabilities") or []

    if not isinstance(vulnerabilities, list):
        raise SystemExit("ERROR: Invalid vulnerability results")

    for vulnerability in vulnerabilities:

        severity = vulnerability.get("Severity")

        if severity not in valid_severities:
            raise SystemExit("ERROR: Invalid vulnerability severity")

        counts[severity] += 1

        if severity in ("HIGH", "CRITICAL"):
            blocked.append({
                "target": target,
                "id": vulnerability.get("VulnerabilityID"),
                "package": vulnerability.get("PkgName"),
                "severity": severity
            })

print("=" * 50)
print("TRIVY SECURITY SUMMARY")
print("=" * 50)

for severity in [
    "UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"
]:
    print(f"{severity}: {counts[severity]}")

print(f"Total vulnerabilities: {sum(counts.values())}")

if blocked:
    print("Blocked vulnerabilities:")

    for item in blocked:
        print(json.dumps(item))

    raise SystemExit(
        "ERROR: HIGH or CRITICAL vulnerabilities detected"
    )

print("SUCCESS: Security quality gate passed")
PY
                        '''
                    }
                }
            }
        }

        stage('Docker Image Tagging') {
            when {
                expression {
                    return params.PUBLISH_IMAGE
                }
            }
            steps {
                sh '''
                    CURRENT_ID=$(docker image inspect \
                      --format '{{.Id}}' "$IMAGE_NAME:$IMAGE_TAG")

                    test "$CURRENT_ID" = "$(cat image-id.txt)"

                    docker tag \
                      "$IMAGE_NAME:$IMAGE_TAG" \
                      "$REGISTRY/$IMAGE_NAME:$IMAGE_TAG"

                    echo "Docker image tagged successfully"
                '''
            }
        }

        stage('Docker Registry Push') {
            when {
                expression {
                    return params.PUBLISH_IMAGE
                }
            }
            steps {
                sh '''
                    docker push \
                      "$REGISTRY/$IMAGE_NAME:$IMAGE_TAG"

                    echo "Docker image published successfully"
                '''
            }
        }

        stage('Verify Published Image') {
            when {
                expression {
                    return params.PUBLISH_IMAGE
                }
            }
            steps {
                sh '''
                    docker pull \
                      "$REGISTRY/$IMAGE_NAME:$IMAGE_TAG"

                    REGISTRY_ID=$(docker image inspect \
                      --format '{{.Id}}' \
                      "$REGISTRY/$IMAGE_NAME:$IMAGE_TAG")

                    EXPECTED_ID=$(cat image-id.txt)

                    echo "Verified image ID: $EXPECTED_ID"
                    echo "Registry image ID: $REGISTRY_ID"

                    if [ "$EXPECTED_ID" != "$REGISTRY_ID" ]; then
                        echo "ERROR: Image ID mismatch"
                        exit 1
                    fi

                    echo "Registry image verified successfully"
                '''
            }
        }
    }

    post {

        always {
            junit(
                testResults: 'target/surefire-reports/*.xml',
                allowEmptyResults: true
            )

            archiveArtifacts(
                artifacts: 'target/*.jar',
                allowEmptyArchive: true,
                fingerprint: true
            )

            archiveArtifacts(
                artifacts: 'trivy-report.json,trivy-*-metadata.json',
                allowEmptyArchive: true
            )

            archiveArtifacts(
                artifacts: 'jar-checksum.txt,image-id.txt',
                allowEmptyArchive: true
            )

            archiveArtifacts(
                artifacts: 'target/site/jacoco/**',
                allowEmptyArchive: true
            )
        }

        success {
            echo 'HRMS application build successful'

            script {
                if (params.PUBLISH_IMAGE) {
                    echo "Published image: ${REGISTRY}/${IMAGE_NAME}:${IMAGE_TAG}"
                } else {
                    echo 'Validation successful. Registry publishing disabled.'
                }
            }
        }

        failure {
            echo 'HRMS application build failed'
            echo 'Review console output and archived reports'
        }

        aborted {
            echo 'HRMS application build aborted'
        }
    }
}
