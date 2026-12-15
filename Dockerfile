# busybox 1.37.0-glibc
FROM busybox@sha256:850f8d5ddea5167d5818f023fbbf809d9dcffc9d3c844e597e26b27b401ab7d5

COPY trivy-plugin /plugins/trivy-plugin/

USER 1001 