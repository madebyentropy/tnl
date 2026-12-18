Release CI writes `hosted.json` here after it verifies the AWS builds in every
supported region. The archives and container image embed the same file. Leave it
out of source builds. Use `--aws-catalog` for a self-hosted control service.
