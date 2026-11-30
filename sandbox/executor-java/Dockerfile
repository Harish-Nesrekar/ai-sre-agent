FROM eclipse-temurin:21-jdk-jammy

ARG JUNIT_VERSION=1.12.2
RUN apt-get update \
    && apt-get install -y --no-install-recommends curl \
    && curl -fsSL "https://repo1.maven.org/maven2/org/junit/platform/junit-platform-console-standalone/${JUNIT_VERSION}/junit-platform-console-standalone-${JUNIT_VERSION}.jar" \
       -o /opt/junit-platform-console-standalone.jar \
    && apt-get purge -y curl \
    && apt-get autoremove -y \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --uid 10001 --create-home sandbox \
    && mkdir -p /workspace/apps /workspace/tests /workspace/tmp /var/log/sre \
    && chown -R sandbox:sandbox /workspace /var/log/sre /opt/junit-platform-console-standalone.jar

USER 10001:10001
WORKDIR /workspace
CMD ["sleep", "2147483"]
