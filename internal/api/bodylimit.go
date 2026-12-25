package api

// maxUploadRequestBody bounds the multipart upload bodies (nupkg/zip, MOF,
// SAML certificate). 64 MiB covers large modules while bounding memory.
const maxUploadRequestBody = 64 << 20 // 64 MiB
