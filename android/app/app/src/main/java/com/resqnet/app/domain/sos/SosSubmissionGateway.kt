package com.resqnet.app.domain.sos

interface SosSubmissionGateway {
    suspend fun submit(draft: SosDraft): SosSubmissionResult
}

class LocalOnlySosSubmissionGateway : SosSubmissionGateway {
    override suspend fun submit(draft: SosDraft): SosSubmissionResult =
        SosSubmissionResult.LocalOnly(messageId = draft.messageId)
}
