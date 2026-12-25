# SENTINEL: Tool Schemas (version 2.0)

Design schemas (JSON Schema 2020-12). They have not yet been implemented as Pydantic models.

## Conventions
- Every input carries `schema_version: "2.0"`. Success is `{"ok":true,"schema_version":"2.0","data":…}`; output schemas and examples below show `data`.
- Unknown fields are rejected. No tool root uses `oneOf`, `anyOf` or `allOf`, because some model APIs refuse them there; unions are nested under `target`.
- `INVALID_INPUT` and `INTERNAL` can come from any tool.
- No tool signs, approves, resumes, pauses, cancels, finishes, accepts credentials, sets the data mode or runs commands. Those are operator CLI actions.
- Error messages are engine templates. They never echo paths, URLs or target text.
- Pagination: `limit` 1 to 100 (default 25) with an opaque `cursor`.

## Pydantic contract (for implementation)
All models: `model_config = ConfigDict(strict=True, extra="forbid", frozen=True)`. Unions use `Field(discriminator="mode")` or `"kind"`. Published JSON Schema is generated from the models, and CI fails if it drifts from the approved version of this file. Adapters may transform schemas for a provider; the engine always revalidates against the originals.

## Error envelope

```json
{"type":"object","additionalProperties":false,"properties":{"ok":{"const":false},"schema_version":{"type":"string","const":"2.0"},"error":{"oneOf":[{"type":"object","additionalProperties":false,"properties":{"category":{"type":"string","const":"invalid_request"},"code":{"type":"string","enum":["INVALID_INPUT","NOT_FOUND","NOT_SUPPORTED","INVALID_STATE","INCOMPLETE_SCOPE"]},"message":{"type":"string","maxLength":2000},"retryable":{"type":"boolean"}},"required":["category","code","message","retryable"]},{"type":"object","additionalProperties":false,"properties":{"category":{"type":"string","const":"unauthorized"},"code":{"type":"string","enum":["AUTHORIZATION_REQUIRED","AUTHORIZATION_EXPIRED","DATA_POLICY_DENIED"]},"message":{"type":"string","maxLength":2000},"retryable":{"type":"boolean"}},"required":["category","code","message","retryable"]},{"type":"object","additionalProperties":false,"properties":{"category":{"type":"string","const":"out_of_scope"},"code":{"type":"string","enum":["SCOPE_VIOLATION","SIDE_EFFECT_BLOCKED"]},"message":{"type":"string","maxLength":2000},"retryable":{"type":"boolean"}},"required":["category","code","message","retryable"]},{"type":"object","additionalProperties":false,"properties":{"category":{"type":"string","const":"approval"},"code":{"type":"string","enum":["APPROVAL_REQUIRED","APPROVAL_INVALID"]},"message":{"type":"string","maxLength":2000},"retryable":{"type":"boolean"}},"required":["category","code","message","retryable"]},{"type":"object","additionalProperties":false,"properties":{"category":{"type":"string","const":"scanner"},"code":{"type":"string","enum":["TOOL_UNAVAILABLE","TOOL_INTEGRITY_FAILED","SCANNER_FAILED","TARGET_UNREACHABLE"]},"message":{"type":"string","maxLength":2000},"retryable":{"type":"boolean"}},"required":["category","code","message","retryable"]},{"type":"object","additionalProperties":false,"properties":{"category":{"type":"string","const":"limit"},"code":{"type":"string","enum":["BUDGET_EXHAUSTED","STOPPED"]},"message":{"type":"string","maxLength":2000},"retryable":{"type":"boolean"}},"required":["category","code","message","retryable"]},{"type":"object","additionalProperties":false,"properties":{"category":{"type":"string","const":"internal"},"code":{"type":"string","enum":["INTERNAL"]},"message":{"type":"string","maxLength":2000},"retryable":{"type":"boolean"}},"required":["category","code","message","retryable"]}]}},"required":["ok","schema_version","error"]}
```

| Category | Codes |
|---|---|
| invalid_request | INVALID_INPUT, NOT_FOUND, NOT_SUPPORTED, INVALID_STATE, INCOMPLETE_SCOPE |
| unauthorized | AUTHORIZATION_REQUIRED, AUTHORIZATION_EXPIRED, DATA_POLICY_DENIED |
| out_of_scope | SCOPE_VIOLATION, SIDE_EFFECT_BLOCKED |
| approval | APPROVAL_REQUIRED, APPROVAL_INVALID |
| scanner | TOOL_UNAVAILABLE, TOOL_INTEGRITY_FAILED, SCANNER_FAILED, TARGET_UNREACHABLE |
| limit | BUDGET_EXHAUSTED, STOPPED |
| internal | INTERNAL |


## Scope model (operator-signed, not a tool input)
All fields are required, so an incomplete scope cannot be signed. Cross-field rules the model validator enforces: live modes need at least one target; repository modes need `repository_path`; `not_after` is later than `not_before` by at most 7 days; `production` forbids `allow_page_load_gets`.

```json
{"type":"object","additionalProperties":false,"properties":{"schema_version":{"type":"string","const":"2.0"},"assessment_id":{"type":"string","pattern":"^A-[a-z0-9]{4,32}$"},"mode":{"type":"string","enum":["repository_audit","live","combined"]},"repository_path":{"anyOf":[{"type":"string","minLength":1,"maxLength":4096},{"type":"null"}]},"targets":{"type":"array","items":{"type":"object","additionalProperties":false,"properties":{"origin":{"type":"string","format":"uri","pattern":"^https?://[^@\\s]+$","maxLength":2000},"addresses":{"type":"array","items":{"type":"string","maxLength":2000},"maxItems":100,"minItems":1,"uniqueItems":true},"address_class":{"type":"string","enum":["public","private","loopback"]}},"required":["origin","addresses","address_class"]},"maxItems":100},"environment":{"type":"string","enum":["local","staging","production"]},"profile":{"type":"string","enum":["passive_only","safe_active","dry_run","custom"]},"limits":{"type":"object","additionalProperties":false,"properties":{"rps":{"type":"integer","minimum":1,"maximum":20},"concurrency":{"type":"integer","minimum":1,"maximum":4},"total_requests":{"type":"integer","minimum":1,"maximum":10000},"timeout_s":{"type":"integer","minimum":1,"maximum":60}},"required":["rps","concurrency","total_requests","timeout_s"]},"not_before":{"type":"string","format":"date-time"},"not_after":{"type":"string","format":"date-time"},"excluded_paths":{"type":"array","items":{"type":"string","pattern":"^/","maxLength":500},"maxItems":100},"allow_page_load_gets":{"type":"boolean"},"data_mode":{"type":"string","enum":["local_only","metadata_only","source_assisted"]},"account_refs":{"type":"array","items":{"type":"string","maxLength":2000},"maxItems":100}},"required":["schema_version","assessment_id","mode","repository_path","targets","environment","profile","limits","not_before","not_after","excluded_paths","allow_page_load_gets","data_mode","account_refs"]}
```


## `sentinel_get_capabilities`

**Purpose:** Report implemented and installed features.

- **Permission:** none
- **Data mode:** Any mode
- **Side effects:** None
- **Errors:** common only


**Input**

```json
{"type":"object","additionalProperties":false,"properties":{"schema_version":{"type":"string","const":"2.0"}},"required":["schema_version"]}
```

**Output data**

```json
{"type":"object","additionalProperties":false,"properties":{"engine_version":{"type":"string","maxLength":2000},"features":{"type":"array","items":{"type":"object","additionalProperties":false,"properties":{"name":{"type":"string","maxLength":2000},"status":{"type":"string","enum":["implemented","partial","planned","unsupported"]},"available":{"type":"boolean"}},"required":["name","status","available"]},"maxItems":100}},"required":["engine_version","features"]}
```

**Example request**

```json
{"schema_version":"2.0"}
```

**Example response data**

```json
{"engine_version":"0.1.0","features":[{"name":"combined","status":"planned","available":false}]}
```


## `sentinel_initialize_assessment`

**Purpose:** Create an assessment and a draft scope. Authorizes nothing. The agent cannot set the data mode.

- **Permission:** none
- **Data mode:** Any mode
- **Side effects:** Writes a draft
- **Errors:** NOT_SUPPORTED, SCOPE_VIOLATION


**Input**

```json
{"type":"object","additionalProperties":false,"properties":{"schema_version":{"type":"string","const":"2.0"},"target":{"oneOf":[{"type":"object","additionalProperties":false,"properties":{"mode":{"type":"string","const":"repository_audit"},"repository_path":{"type":"string","minLength":1,"maxLength":4096}},"required":["mode","repository_path"]},{"type":"object","additionalProperties":false,"properties":{"mode":{"type":"string","const":"live"},"target_url":{"type":"string","format":"uri","pattern":"^https?://[^@\\s]+$","maxLength":2000},"environment":{"type":"string","enum":["local","staging","production"]},"profile":{"type":"string","enum":["passive_only","safe_active","dry_run","custom"]},"limits":{"type":"object","additionalProperties":false,"properties":{"rps":{"type":"integer","minimum":1,"maximum":20},"concurrency":{"type":"integer","minimum":1,"maximum":4},"total_requests":{"type":"integer","minimum":1,"maximum":10000}},"required":[]},"excluded_paths":{"type":"array","items":{"type":"string","pattern":"^/","maxLength":500},"maxItems":100}},"required":["mode","target_url","environment","profile"]},{"type":"object","additionalProperties":false,"properties":{"mode":{"type":"string","const":"combined"},"repository_path":{"type":"string","minLength":1,"maxLength":4096},"target_url":{"type":"string","format":"uri","pattern":"^https?://[^@\\s]+$","maxLength":2000},"environment":{"type":"string","enum":["local","staging","production"]},"profile":{"type":"string","enum":["passive_only","safe_active","dry_run","custom"]},"limits":{"type":"object","additionalProperties":false,"properties":{"rps":{"type":"integer","minimum":1,"maximum":20},"concurrency":{"type":"integer","minimum":1,"maximum":4},"total_requests":{"type":"integer","minimum":1,"maximum":10000}},"required":[]},"excluded_paths":{"type":"array","items":{"type":"string","pattern":"^/","maxLength":500},"maxItems":100}},"required":["mode","repository_path","target_url","environment","profile"]}]}},"required":["schema_version","target"]}
```

**Output data**

```json
{"type":"object","additionalProperties":false,"properties":{"assessment_id":{"type":"string","pattern":"^A-[a-z0-9]{4,32}$"},"state":{"type":"string","enum":["awaiting_authorization","ready","running","awaiting_approval","paused","interrupted","completed","failed","stopped","cancelled"]},"approval":{"type":"object","additionalProperties":false,"properties":{"command":{"type":"string","maxLength":2000},"reason_code":{"type":"string","enum":["scope_signature","check_approval","resume"]}},"required":["command","reason_code"]}},"required":["assessment_id","state","approval"]}
```

**Example request**

```json
{"schema_version":"2.0","target":{"mode":"live","target_url":"http://localhost:3000","environment":"local","profile":"safe_active"}}
```

**Example response data**

```json
{"assessment_id":"A-7f3k","state":"awaiting_authorization","approval":{"command":"sentinel approve A-7f3k","reason_code":"scope_signature"}}
```


## `sentinel_discover_application`

**Purpose:** Start discovery of a live target. Asynchronous.

- **Permission:** signed_scope
- **Data mode:** Any mode
- **Side effects:** Sends passive requests
- **Errors:** AUTHORIZATION_REQUIRED, AUTHORIZATION_EXPIRED, INVALID_STATE, TOOL_UNAVAILABLE, TOOL_INTEGRITY_FAILED, STOPPED, TARGET_UNREACHABLE, SCOPE_VIOLATION


**Input**

```json
{"type":"object","additionalProperties":false,"properties":{"schema_version":{"type":"string","const":"2.0"},"assessment_id":{"type":"string","pattern":"^A-[a-z0-9]{4,32}$"}},"required":["schema_version","assessment_id"]}
```

**Output data**

```json
{"type":"object","additionalProperties":false,"properties":{"job_id":{"anyOf":[{"type":"string","pattern":"^J-[a-z0-9]{4,32}$"},{"type":"null"}]},"assessment_id":{"type":"string","pattern":"^A-[a-z0-9]{4,32}$"},"state":{"type":"string","enum":["awaiting_authorization","ready","running","awaiting_approval","paused","interrupted","completed","failed","stopped","cancelled"]},"approval":{"anyOf":[{"type":"object","additionalProperties":false,"properties":{"command":{"type":"string","maxLength":2000},"reason_code":{"type":"string","enum":["scope_signature","check_approval","resume"]}},"required":["command","reason_code"]},{"type":"null"}]}},"required":["job_id","assessment_id","state","approval"]}
```

**Example request**

```json
{"schema_version":"2.0","assessment_id":"A-7f3k"}
```

**Example response data**

```json
{"job_id":"J-0001","assessment_id":"A-7f3k","state":"running","approval":null}
```


## `sentinel_audit_repository`

**Purpose:** Start static audit of the signed repository path. Asynchronous; never executes project code.

- **Permission:** signed_scope
- **Data mode:** Any mode
- **Side effects:** Reads files locally
- **Errors:** AUTHORIZATION_REQUIRED, AUTHORIZATION_EXPIRED, INVALID_STATE, TOOL_UNAVAILABLE, TOOL_INTEGRITY_FAILED, STOPPED, SCANNER_FAILED


**Input**

```json
{"type":"object","additionalProperties":false,"properties":{"schema_version":{"type":"string","const":"2.0"},"assessment_id":{"type":"string","pattern":"^A-[a-z0-9]{4,32}$"},"checks":{"type":"array","items":{"type":"string","enum":["static","secrets","dependencies","vibe_guard"]},"maxItems":100,"minItems":1,"uniqueItems":true}},"required":["schema_version","assessment_id"]}
```

**Output data**

```json
{"type":"object","additionalProperties":false,"properties":{"job_id":{"anyOf":[{"type":"string","pattern":"^J-[a-z0-9]{4,32}$"},{"type":"null"}]},"assessment_id":{"type":"string","pattern":"^A-[a-z0-9]{4,32}$"},"state":{"type":"string","enum":["awaiting_authorization","ready","running","awaiting_approval","paused","interrupted","completed","failed","stopped","cancelled"]},"approval":{"anyOf":[{"type":"object","additionalProperties":false,"properties":{"command":{"type":"string","maxLength":2000},"reason_code":{"type":"string","enum":["scope_signature","check_approval","resume"]}},"required":["command","reason_code"]},{"type":"null"}]}},"required":["job_id","assessment_id","state","approval"]}
```

**Example request**

```json
{"schema_version":"2.0","assessment_id":"A-9m2p","checks":["secrets"]}
```

**Example response data**

```json
{"job_id":"J-0002","assessment_id":"A-9m2p","state":"running","approval":null}
```


## `sentinel_run_assessment`

**Purpose:** Plan (dry_run) or start live checks. Unapproved checks are not run.

- **Permission:** signed_scope; check_approval for approval-bound checks
- **Data mode:** operation is null unless source_assisted
- **Side effects:** Sends requests
- **Errors:** AUTHORIZATION_REQUIRED, AUTHORIZATION_EXPIRED, INVALID_STATE, TOOL_UNAVAILABLE, TOOL_INTEGRITY_FAILED, STOPPED, APPROVAL_REQUIRED, APPROVAL_INVALID, BUDGET_EXHAUSTED, SIDE_EFFECT_BLOCKED, NOT_SUPPORTED


**Input**

```json
{"type":"object","additionalProperties":false,"properties":{"schema_version":{"type":"string","const":"2.0"},"assessment_id":{"type":"string","pattern":"^A-[a-z0-9]{4,32}$"},"categories":{"type":"array","items":{"type":"string","enum":["configuration","authentication","authorization"]},"maxItems":100,"minItems":1,"uniqueItems":true},"dry_run":{"type":"boolean"}},"required":["schema_version","assessment_id","dry_run"]}
```

**Output data**

```json
{"type":"object","additionalProperties":false,"properties":{"job_id":{"anyOf":[{"type":"string","pattern":"^J-[a-z0-9]{4,32}$"},{"type":"null"}]},"assessment_id":{"type":"string","pattern":"^A-[a-z0-9]{4,32}$"},"state":{"type":"string","enum":["awaiting_authorization","ready","running","awaiting_approval","paused","interrupted","completed","failed","stopped","cancelled"]},"planned_checks":{"type":"array","items":{"type":"object","additionalProperties":false,"properties":{"check_id":{"type":"string","pattern":"^C-[a-z0-9]{4,32}$"},"category":{"type":"string","enum":["configuration","authentication","authorization"]},"operation":{"anyOf":[{"type":"string","maxLength":2000},{"type":"null"}]},"side_effect":{"type":"string","enum":["passive_observation","read_only_verification","controlled_state_change","potentially_destructive","prohibited"]},"max_requests":{"type":"integer","minimum":1,"maximum":100},"approval_status":{"type":"string","enum":["not_required","required","approved"]}},"required":["check_id","category","operation","side_effect","max_requests","approval_status"]},"maxItems":100},"approval":{"anyOf":[{"type":"object","additionalProperties":false,"properties":{"command":{"type":"string","maxLength":2000},"reason_code":{"type":"string","enum":["scope_signature","check_approval","resume"]}},"required":["command","reason_code"]},{"type":"null"}]}},"required":["job_id","assessment_id","state","planned_checks","approval"]}
```

**Example request**

```json
{"schema_version":"2.0","assessment_id":"A-7f3k","categories":["authorization"],"dry_run":true}
```

**Example response data**

```json
{"job_id":null,"assessment_id":"A-7f3k","state":"awaiting_approval","planned_checks":[{"check_id":"C-0012","category":"authorization","operation":null,"side_effect":"controlled_state_change","max_requests":8,"approval_status":"required"}],"approval":{"command":"sentinel approve A-7f3k","reason_code":"check_approval"}}
```


## `sentinel_get_assessment_status`

**Purpose:** Show one assessment, or list recent ones.

- **Permission:** none
- **Data mode:** inventory: source_assisted only; verification_result: not in local_only
- **Side effects:** None
- **Errors:** NOT_FOUND


**Input**

```json
{"type":"object","additionalProperties":false,"properties":{"schema_version":{"type":"string","const":"2.0"},"assessment_id":{"type":"string","pattern":"^A-[a-z0-9]{4,32}$"},"cursor":{"type":"string","maxLength":200},"limit":{"type":"integer","minimum":1,"maximum":100}},"required":["schema_version"]}
```

**Output data**

```json
{"type":"object","additionalProperties":false,"properties":{"assessments":{"type":"array","items":{"type":"object","additionalProperties":false,"properties":{"assessment_id":{"type":"string","pattern":"^A-[a-z0-9]{4,32}$"},"kind":{"type":"string","enum":["assessment","verification"]},"parent_id":{"anyOf":[{"type":"string","pattern":"^A-[a-z0-9]{4,32}$"},{"type":"null"}]},"state":{"type":"string","enum":["awaiting_authorization","ready","running","awaiting_approval","paused","interrupted","completed","failed","stopped","cancelled"]},"phase":{"type":"string","enum":["none","discovery","audit","testing","validation","reporting"]},"data_mode":{"type":"string","enum":["local_only","metadata_only","source_assisted"]},"checks":{"type":"object","additionalProperties":false,"properties":{"done":{"type":"integer","minimum":0},"running":{"type":"integer","minimum":0},"pending":{"type":"integer","minimum":0},"failed":{"type":"integer","minimum":0},"skipped":{"type":"integer","minimum":0},"indeterminate":{"type":"integer","minimum":0}},"required":["done","running","pending","failed","skipped","indeterminate"]},"requests_used":{"type":"integer","minimum":0},"request_budget":{"type":"integer","minimum":0},"reason_code":{"anyOf":[{"type":"string","enum":["operator","circuit_breaker","budget_exhausted","authorization_expired","engine_restart","integrity_failure"]},{"type":"null"}]},"inventory":{"anyOf":[{"type":"array","items":{"type":"string","maxLength":2000},"maxItems":100},{"type":"null"}]},"verification_result":{"anyOf":[{"type":"string","enum":["fixed","partially_fixed","still_vulnerable","regression_introduced","unable_to_verify"]},{"type":"null"}]}},"required":["assessment_id","kind","parent_id","state","phase","data_mode","checks","requests_used","request_budget","reason_code","inventory","verification_result"]},"maxItems":100},"next_cursor":{"anyOf":[{"type":"string","maxLength":200},{"type":"null"}]}},"required":["assessments","next_cursor"]}
```

**Example request**

```json
{"schema_version":"2.0","assessment_id":"A-7f3k"}
```

**Example response data**

```json
{"assessments":[{"assessment_id":"A-7f3k","kind":"assessment","parent_id":null,"state":"running","phase":"testing","data_mode":"metadata_only","checks":{"done":9,"running":1,"pending":4,"failed":0,"skipped":0,"indeterminate":0},"requests_used":212,"request_budget":2000,"reason_code":null,"inventory":null,"verification_result":null}],"next_cursor":null}
```


## `sentinel_get_findings`

**Purpose:** List finding summaries, paginated.

- **Permission:** none
- **Data mode:** Denied in local_only; location only in source_assisted
- **Side effects:** None
- **Errors:** NOT_FOUND, DATA_POLICY_DENIED


**Input**

```json
{"type":"object","additionalProperties":false,"properties":{"schema_version":{"type":"string","const":"2.0"},"assessment_id":{"type":"string","pattern":"^A-[a-z0-9]{4,32}$"},"status":{"type":"array","items":{"type":"string","enum":["confirmed","likely","potential","informational","false_positive","unable_to_verify"]},"maxItems":100,"uniqueItems":true},"min_severity":{"type":"string","enum":["critical","high","medium","low","info"]},"cursor":{"type":"string","maxLength":200},"limit":{"type":"integer","minimum":1,"maximum":100}},"required":["schema_version","assessment_id"]}
```

**Output data**

```json
{"type":"object","additionalProperties":false,"properties":{"findings":{"type":"array","items":{"type":"object","additionalProperties":false,"properties":{"finding_id":{"type":"string","pattern":"^F-[a-z0-9]{4,32}$"},"title":{"type":"string","maxLength":2000},"severity":{"type":"string","enum":["critical","high","medium","low","info"]},"status":{"type":"string","enum":["confirmed","likely","potential","informational","false_positive","unable_to_verify"]},"location":{"anyOf":[{"type":"string","maxLength":2000},{"type":"null"}]}},"required":["finding_id","title","severity","status","location"]},"maxItems":100},"next_cursor":{"anyOf":[{"type":"string","maxLength":200},{"type":"null"}]},"total":{"type":"integer","minimum":0}},"required":["findings","next_cursor","total"]}
```

**Example request**

```json
{"schema_version":"2.0","assessment_id":"A-7f3k","limit":25}
```

**Example response data**

```json
{"findings":[{"finding_id":"F-a1b2","title":"Object readable by another user","severity":"high","status":"confirmed","location":null}],"next_cursor":null,"total":1}
```


## `sentinel_validate_finding`

**Purpose:** Re-run a finding's validator. Asynchronous; the agent cannot set the result.

- **Permission:** signed_scope; check_approval as required
- **Data mode:** Needs a finding id, so not usable in local_only
- **Side effects:** Creates a verification assessment if the original is terminal; may send requests
- **Errors:** NOT_FOUND, NOT_SUPPORTED, AUTHORIZATION_REQUIRED, AUTHORIZATION_EXPIRED, APPROVAL_REQUIRED, APPROVAL_INVALID, BUDGET_EXHAUSTED, STOPPED, DATA_POLICY_DENIED


**Input**

```json
{"type":"object","additionalProperties":false,"properties":{"schema_version":{"type":"string","const":"2.0"},"finding_id":{"type":"string","pattern":"^F-[a-z0-9]{4,32}$"}},"required":["schema_version","finding_id"]}
```

**Output data**

```json
{"type":"object","additionalProperties":false,"properties":{"finding_id":{"type":"string","pattern":"^F-[a-z0-9]{4,32}$"},"run_assessment_id":{"type":"string","pattern":"^A-[a-z0-9]{4,32}$"},"job_id":{"anyOf":[{"type":"string","pattern":"^J-[a-z0-9]{4,32}$"},{"type":"null"}]},"state":{"type":"string","enum":["awaiting_authorization","ready","running","awaiting_approval","paused","interrupted","completed","failed","stopped","cancelled"]},"approval":{"anyOf":[{"type":"object","additionalProperties":false,"properties":{"command":{"type":"string","maxLength":2000},"reason_code":{"type":"string","enum":["scope_signature","check_approval","resume"]}},"required":["command","reason_code"]},{"type":"null"}]}},"required":["finding_id","run_assessment_id","job_id","state","approval"]}
```

**Example request**

```json
{"schema_version":"2.0","finding_id":"F-a1b2"}
```

**Example response data**

```json
{"finding_id":"F-a1b2","run_assessment_id":"A-8q1z","job_id":null,"state":"awaiting_authorization","approval":{"command":"sentinel approve A-8q1z","reason_code":"scope_signature"}}
```


## `sentinel_retest_finding`

**Purpose:** Retest after a fix, including a control that legitimate access works. Asynchronous; result appears in status.

- **Permission:** signed_scope; check_approval as required
- **Data mode:** Needs a finding id, so not usable in local_only
- **Side effects:** Creates a verification assessment if the original is terminal; may send requests
- **Errors:** NOT_FOUND, NOT_SUPPORTED, AUTHORIZATION_REQUIRED, AUTHORIZATION_EXPIRED, APPROVAL_REQUIRED, APPROVAL_INVALID, BUDGET_EXHAUSTED, STOPPED, DATA_POLICY_DENIED


**Input**

```json
{"type":"object","additionalProperties":false,"properties":{"schema_version":{"type":"string","const":"2.0"},"finding_id":{"type":"string","pattern":"^F-[a-z0-9]{4,32}$"}},"required":["schema_version","finding_id"]}
```

**Output data**

```json
{"type":"object","additionalProperties":false,"properties":{"finding_id":{"type":"string","pattern":"^F-[a-z0-9]{4,32}$"},"run_assessment_id":{"type":"string","pattern":"^A-[a-z0-9]{4,32}$"},"job_id":{"anyOf":[{"type":"string","pattern":"^J-[a-z0-9]{4,32}$"},{"type":"null"}]},"state":{"type":"string","enum":["awaiting_authorization","ready","running","awaiting_approval","paused","interrupted","completed","failed","stopped","cancelled"]},"approval":{"anyOf":[{"type":"object","additionalProperties":false,"properties":{"command":{"type":"string","maxLength":2000},"reason_code":{"type":"string","enum":["scope_signature","check_approval","resume"]}},"required":["command","reason_code"]},{"type":"null"}]}},"required":["finding_id","run_assessment_id","job_id","state","approval"]}
```

**Example request**

```json
{"schema_version":"2.0","finding_id":"F-a1b2"}
```

**Example response data**

```json
{"finding_id":"F-a1b2","run_assessment_id":"A-8q1z","job_id":null,"state":"awaiting_authorization","approval":{"command":"sentinel approve A-8q1z","reason_code":"scope_signature"}}
```


## `sentinel_generate_report`

**Purpose:** Write a report file locally. MVP: markdown, json.

- **Permission:** none
- **Data mode:** path is null unless source_assisted
- **Side effects:** Writes into the assessment folder
- **Errors:** NOT_FOUND, NOT_SUPPORTED


**Input**

```json
{"type":"object","additionalProperties":false,"properties":{"schema_version":{"type":"string","const":"2.0"},"assessment_id":{"type":"string","pattern":"^A-[a-z0-9]{4,32}$"},"format":{"type":"string","enum":["markdown","json","html","pdf"]},"audience":{"type":"string","enum":["developer","technical"]}},"required":["schema_version","assessment_id","format"]}
```

**Output data**

```json
{"type":"object","additionalProperties":false,"properties":{"report_id":{"type":"string","pattern":"^R-[a-z0-9]{4,32}$"},"partial":{"type":"boolean"},"path":{"anyOf":[{"type":"string","maxLength":2000},{"type":"null"}]},"sha256":{"type":"string","pattern":"^[0-9a-f]{64}$"}},"required":["report_id","partial","path","sha256"]}
```

**Example request**

```json
{"schema_version":"2.0","assessment_id":"A-7f3k","format":"markdown"}
```

**Example response data**

```json
{"report_id":"R-0001","partial":false,"path":null,"sha256":"0000000000000000000000000000000000000000000000000000000000000000"}
```


## `sentinel_stop_assessment`

**Purpose:** Emergency stop of one assessment, or of all non-terminal ones. Terminal and irreversible. Idempotent.

- **Permission:** none
- **Data mode:** Any mode
- **Side effects:** Aborts connections, kills sandboxes, sets state stopped
- **Errors:** NOT_FOUND


**Input**

```json
{"type":"object","additionalProperties":false,"properties":{"schema_version":{"type":"string","const":"2.0"},"target":{"oneOf":[{"type":"object","additionalProperties":false,"properties":{"kind":{"type":"string","const":"assessment"},"assessment_id":{"type":"string","pattern":"^A-[a-z0-9]{4,32}$"}},"required":["kind","assessment_id"]},{"type":"object","additionalProperties":false,"properties":{"kind":{"type":"string","const":"all"}},"required":["kind"]}]},"reason_code":{"type":"string","enum":["user_request","unexpected_behavior","safety_concern"]}},"required":["schema_version","target","reason_code"]}
```

**Output data**

```json
{"type":"object","additionalProperties":false,"properties":{"results":{"type":"array","items":{"type":"object","additionalProperties":false,"properties":{"assessment_id":{"type":"string","pattern":"^A-[a-z0-9]{4,32}$"},"previous_state":{"type":"string","enum":["awaiting_authorization","ready","running","awaiting_approval","paused","interrupted","completed","failed","stopped","cancelled"]},"state":{"type":"string","enum":["awaiting_authorization","ready","running","awaiting_approval","paused","interrupted","completed","failed","stopped","cancelled"]}},"required":["assessment_id","previous_state","state"]},"maxItems":100}},"required":["results"]}
```

**Example request**

```json
{"schema_version":"2.0","target":{"kind":"assessment","assessment_id":"A-7f3k"},"reason_code":"user_request"}
```

**Example response data**

```json
{"results":[{"assessment_id":"A-7f3k","previous_state":"running","state":"stopped"}]}
```


## `sentinel_explain_finding`

**Purpose:** Facts needed to explain one finding.

- **Permission:** none
- **Data mode:** Denied in local_only; location, reproduction and untrusted are null unless source_assisted
- **Side effects:** None
- **Errors:** NOT_FOUND, DATA_POLICY_DENIED


**Input**

```json
{"type":"object","additionalProperties":false,"properties":{"schema_version":{"type":"string","const":"2.0"},"finding_id":{"type":"string","pattern":"^F-[a-z0-9]{4,32}$"},"level":{"type":"string","enum":["developer","technical"]}},"required":["schema_version","finding_id"]}
```

**Output data**

```json
{"type":"object","additionalProperties":false,"properties":{"finding":{"type":"object","additionalProperties":false,"properties":{"finding_id":{"type":"string","pattern":"^F-[a-z0-9]{4,32}$"},"title":{"type":"string","maxLength":2000},"severity":{"type":"string","enum":["critical","high","medium","low","info"]},"status":{"type":"string","enum":["confirmed","likely","potential","informational","false_positive","unable_to_verify"]},"location":{"anyOf":[{"type":"string","maxLength":2000},{"type":"null"}]}},"required":["finding_id","title","severity","status","location"]},"summary":{"type":"string","maxLength":2000},"impact":{"type":"string","maxLength":2000},"remediation":{"type":"string","maxLength":2000},"confidence":{"type":"string","enum":["high","medium","low"]},"cwe":{"type":"string","maxLength":2000},"owasp":{"type":"array","items":{"type":"string","maxLength":2000},"maxItems":100},"cvss":{"anyOf":[{"type":"object","additionalProperties":false,"properties":{"version":{"type":"string","const":"4.0"},"vector":{"type":"string","maxLength":2000},"score":{"type":"number","minimum":0,"maximum":10}},"required":["version","vector","score"]},{"type":"null"}]},"references":{"type":"array","items":{"type":"string","maxLength":2000},"maxItems":100},"reproduction":{"anyOf":[{"type":"array","items":{"type":"string","maxLength":2000},"maxItems":100},{"type":"null"}]},"untrusted":{"anyOf":[{"type":"object","additionalProperties":false,"properties":{"evidence_excerpts":{"type":"array","items":{"type":"string","maxLength":2000},"maxItems":100},"source_snippet":{"anyOf":[{"type":"string","maxLength":2000},{"type":"null"}]}},"required":["evidence_excerpts","source_snippet"]},{"type":"null"}]}},"required":["finding","summary","impact","remediation","confidence","cwe","owasp","cvss","references","reproduction","untrusted"]}
```

**Example request**

```json
{"schema_version":"2.0","finding_id":"F-a1b2"}
```

**Example response data**

```json
{"finding":{"finding_id":"F-a1b2","title":"Object readable by another user","severity":"high","status":"confirmed","location":null},"summary":"A signed-in user can read another user's object.","impact":"Disclosure of other users' data.","remediation":"Filter the lookup by the session's user id.","confidence":"high","cwe":"CWE-639","owasp":["A01:2025","API1:2023"],"cvss":null,"references":[],"reproduction":null,"untrusted":null}
```
