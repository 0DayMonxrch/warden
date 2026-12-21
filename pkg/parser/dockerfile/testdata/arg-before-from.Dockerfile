ARG BASE=alpine:3.21
FROM ${BASE}
from alpine AS second
USER app
