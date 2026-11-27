# A Hindsight image with Google Workspace SSO and per-bank access control.
#
# Build from the repository root so the extension sources are in context:
#   docker build -f hindsight-extensions/google-sso-acl/Dockerfile -t hindsight-sso .
#
# Override the base with `--build-arg HINDSIGHT_IMAGE=...:latest-slim` if you
# don't need the bundled local embedding/reranking models. Pin it to the release
# your checkout of this extension was tested against.
ARG HINDSIGHT_IMAGE=ghcr.io/vectorize-io/hindsight:latest
FROM ${HINDSIGHT_IMAGE}

# No third-party dependencies beyond the server itself.
COPY hindsight-extensions/google-sso-acl/hindsight_ext_google_sso_acl \
     /app/extensions/hindsight_ext_google_sso_acl
ENV PYTHONPATH=/app/extensions \
    HINDSIGHT_API_TENANT_EXTENSION=hindsight_ext_google_sso_acl:GoogleSsoTenantExtension \
    HINDSIGHT_API_OPERATION_VALIDATOR_EXTENSION=hindsight_ext_google_sso_acl:BankAclValidatorExtension \
    HINDSIGHT_API_HTTP_EXTENSION=hindsight_ext_google_sso_acl:SsoHttpExtension

# Fail the build, rather than the first request, if the package is not importable
# from the interpreter the server actually runs.
RUN /app/api/.venv/bin/python -c "import hindsight_ext_google_sso_acl"
