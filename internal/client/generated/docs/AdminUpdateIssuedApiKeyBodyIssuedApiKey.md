# AdminUpdateIssuedApiKeyBodyIssuedApiKey

## Properties

Name | Type | Description | Notes
------------ | ------------- | ------------- | -------------
**ActorId** | Pointer to **string** |  | [optional] 
**CreateTime** | Pointer to **time.Time** |  | [optional] 
**CreatorEmail** | Pointer to **string** |  | [optional] 
**CreatorId** | Pointer to **string** |  | [optional] 
**CreatorName** | Pointer to **string** |  | [optional] 
**DisplayPrefix** | Pointer to **string** | display_prefix is the token prefix without the trailing underscore (for example \&quot;klawu_uat\&quot;), safe to show in inventory UIs. | [optional] 
**ExpireTime** | Pointer to **time.Time** |  | [optional] 
**ExpiringSoon** | Pointer to **bool** | expiring_soon is true when the key is active and expires within 14 days. Computed at read time, never persisted. | [optional] 
**IpRestriction** | Pointer to [**IPRestriction**](IPRestriction.md) |  | [optional] 
**LastUsedTime** | Pointer to **time.Time** |  | [optional] 
**Metadata** | Pointer to **map[string]interface{}** | metadata is a free-form JSON object for caller-defined attributes (e.g., source, environment, tags). Values may be strings, numbers, booleans, arrays, objects, or null. Total serialized size is capped at 4KB. AIP-148 metadata field. | [optional] 
**Name** | Pointer to **string** |  | [optional] 
**Policies** | Pointer to [**[]TokenPolicy**](TokenPolicy.md) | policies is the authoritative per-organization permission binding. scopes remains the flat union for display only; enforcement must use policies. | [optional] 
**RateLimitPolicy** | Pointer to [**RateLimitPolicy**](RateLimitPolicy.md) |  | [optional] 
**RevocationDescription** | Pointer to **string** | revocation_description provides free-form context for a revocation. Only set when revocation_reason is PRIVILEGE_WITHDRAWN. JSON API change: field was formerly revocation_reason_text. Field number 13 is unchanged so the change is wire-compatible for binary proto encoding. | [optional] 
**RevocationReason** | Pointer to [**RevocationReason**](RevocationReason.md) |  | [optional] [default to REVOCATIONREASON_REVOCATION_REASON_UNSPECIFIED]
**Scopes** | Pointer to **[]string** |  | [optional] 
**Status** | Pointer to [**KeyStatus**](KeyStatus.md) |  | [optional] [default to KEYSTATUS_KEY_STATUS_UNSPECIFIED]
**TokenKind** | Pointer to [**TokenKind**](TokenKind.md) |  | [optional] [default to TOKENKIND_TOKEN_KIND_UNSPECIFIED]
**UpdateTime** | Pointer to **time.Time** |  | [optional] 
**Visibility** | Pointer to [**KeyVisibility**](KeyVisibility.md) |  | [optional] [default to KEYVISIBILITY_KEY_VISIBILITY_UNSPECIFIED]

## Methods

### NewAdminUpdateIssuedApiKeyBodyIssuedApiKey

`func NewAdminUpdateIssuedApiKeyBodyIssuedApiKey() *AdminUpdateIssuedApiKeyBodyIssuedApiKey`

NewAdminUpdateIssuedApiKeyBodyIssuedApiKey instantiates a new AdminUpdateIssuedApiKeyBodyIssuedApiKey object
This constructor will assign default values to properties that have it defined,
and makes sure properties required by API are set, but the set of arguments
will change when the set of required properties is changed

### NewAdminUpdateIssuedApiKeyBodyIssuedApiKeyWithDefaults

`func NewAdminUpdateIssuedApiKeyBodyIssuedApiKeyWithDefaults() *AdminUpdateIssuedApiKeyBodyIssuedApiKey`

NewAdminUpdateIssuedApiKeyBodyIssuedApiKeyWithDefaults instantiates a new AdminUpdateIssuedApiKeyBodyIssuedApiKey object
This constructor will only assign default values to properties that have it defined,
but it doesn't guarantee that properties required by API are set

### GetActorId

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) GetActorId() string`

GetActorId returns the ActorId field if non-nil, zero value otherwise.

### GetActorIdOk

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) GetActorIdOk() (*string, bool)`

GetActorIdOk returns a tuple with the ActorId field if it's non-nil, zero value otherwise
and a boolean to check if the value has been set.

### SetActorId

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) SetActorId(v string)`

SetActorId sets ActorId field to given value.

### HasActorId

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) HasActorId() bool`

HasActorId returns a boolean if a field has been set.

### GetCreateTime

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) GetCreateTime() time.Time`

GetCreateTime returns the CreateTime field if non-nil, zero value otherwise.

### GetCreateTimeOk

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) GetCreateTimeOk() (*time.Time, bool)`

GetCreateTimeOk returns a tuple with the CreateTime field if it's non-nil, zero value otherwise
and a boolean to check if the value has been set.

### SetCreateTime

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) SetCreateTime(v time.Time)`

SetCreateTime sets CreateTime field to given value.

### HasCreateTime

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) HasCreateTime() bool`

HasCreateTime returns a boolean if a field has been set.

### GetCreatorEmail

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) GetCreatorEmail() string`

GetCreatorEmail returns the CreatorEmail field if non-nil, zero value otherwise.

### GetCreatorEmailOk

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) GetCreatorEmailOk() (*string, bool)`

GetCreatorEmailOk returns a tuple with the CreatorEmail field if it's non-nil, zero value otherwise
and a boolean to check if the value has been set.

### SetCreatorEmail

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) SetCreatorEmail(v string)`

SetCreatorEmail sets CreatorEmail field to given value.

### HasCreatorEmail

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) HasCreatorEmail() bool`

HasCreatorEmail returns a boolean if a field has been set.

### GetCreatorId

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) GetCreatorId() string`

GetCreatorId returns the CreatorId field if non-nil, zero value otherwise.

### GetCreatorIdOk

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) GetCreatorIdOk() (*string, bool)`

GetCreatorIdOk returns a tuple with the CreatorId field if it's non-nil, zero value otherwise
and a boolean to check if the value has been set.

### SetCreatorId

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) SetCreatorId(v string)`

SetCreatorId sets CreatorId field to given value.

### HasCreatorId

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) HasCreatorId() bool`

HasCreatorId returns a boolean if a field has been set.

### GetCreatorName

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) GetCreatorName() string`

GetCreatorName returns the CreatorName field if non-nil, zero value otherwise.

### GetCreatorNameOk

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) GetCreatorNameOk() (*string, bool)`

GetCreatorNameOk returns a tuple with the CreatorName field if it's non-nil, zero value otherwise
and a boolean to check if the value has been set.

### SetCreatorName

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) SetCreatorName(v string)`

SetCreatorName sets CreatorName field to given value.

### HasCreatorName

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) HasCreatorName() bool`

HasCreatorName returns a boolean if a field has been set.

### GetDisplayPrefix

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) GetDisplayPrefix() string`

GetDisplayPrefix returns the DisplayPrefix field if non-nil, zero value otherwise.

### GetDisplayPrefixOk

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) GetDisplayPrefixOk() (*string, bool)`

GetDisplayPrefixOk returns a tuple with the DisplayPrefix field if it's non-nil, zero value otherwise
and a boolean to check if the value has been set.

### SetDisplayPrefix

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) SetDisplayPrefix(v string)`

SetDisplayPrefix sets DisplayPrefix field to given value.

### HasDisplayPrefix

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) HasDisplayPrefix() bool`

HasDisplayPrefix returns a boolean if a field has been set.

### GetExpireTime

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) GetExpireTime() time.Time`

GetExpireTime returns the ExpireTime field if non-nil, zero value otherwise.

### GetExpireTimeOk

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) GetExpireTimeOk() (*time.Time, bool)`

GetExpireTimeOk returns a tuple with the ExpireTime field if it's non-nil, zero value otherwise
and a boolean to check if the value has been set.

### SetExpireTime

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) SetExpireTime(v time.Time)`

SetExpireTime sets ExpireTime field to given value.

### HasExpireTime

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) HasExpireTime() bool`

HasExpireTime returns a boolean if a field has been set.

### GetExpiringSoon

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) GetExpiringSoon() bool`

GetExpiringSoon returns the ExpiringSoon field if non-nil, zero value otherwise.

### GetExpiringSoonOk

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) GetExpiringSoonOk() (*bool, bool)`

GetExpiringSoonOk returns a tuple with the ExpiringSoon field if it's non-nil, zero value otherwise
and a boolean to check if the value has been set.

### SetExpiringSoon

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) SetExpiringSoon(v bool)`

SetExpiringSoon sets ExpiringSoon field to given value.

### HasExpiringSoon

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) HasExpiringSoon() bool`

HasExpiringSoon returns a boolean if a field has been set.

### GetIpRestriction

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) GetIpRestriction() IPRestriction`

GetIpRestriction returns the IpRestriction field if non-nil, zero value otherwise.

### GetIpRestrictionOk

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) GetIpRestrictionOk() (*IPRestriction, bool)`

GetIpRestrictionOk returns a tuple with the IpRestriction field if it's non-nil, zero value otherwise
and a boolean to check if the value has been set.

### SetIpRestriction

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) SetIpRestriction(v IPRestriction)`

SetIpRestriction sets IpRestriction field to given value.

### HasIpRestriction

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) HasIpRestriction() bool`

HasIpRestriction returns a boolean if a field has been set.

### GetLastUsedTime

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) GetLastUsedTime() time.Time`

GetLastUsedTime returns the LastUsedTime field if non-nil, zero value otherwise.

### GetLastUsedTimeOk

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) GetLastUsedTimeOk() (*time.Time, bool)`

GetLastUsedTimeOk returns a tuple with the LastUsedTime field if it's non-nil, zero value otherwise
and a boolean to check if the value has been set.

### SetLastUsedTime

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) SetLastUsedTime(v time.Time)`

SetLastUsedTime sets LastUsedTime field to given value.

### HasLastUsedTime

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) HasLastUsedTime() bool`

HasLastUsedTime returns a boolean if a field has been set.

### GetMetadata

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) GetMetadata() map[string]interface{}`

GetMetadata returns the Metadata field if non-nil, zero value otherwise.

### GetMetadataOk

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) GetMetadataOk() (*map[string]interface{}, bool)`

GetMetadataOk returns a tuple with the Metadata field if it's non-nil, zero value otherwise
and a boolean to check if the value has been set.

### SetMetadata

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) SetMetadata(v map[string]interface{})`

SetMetadata sets Metadata field to given value.

### HasMetadata

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) HasMetadata() bool`

HasMetadata returns a boolean if a field has been set.

### GetName

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) GetName() string`

GetName returns the Name field if non-nil, zero value otherwise.

### GetNameOk

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) GetNameOk() (*string, bool)`

GetNameOk returns a tuple with the Name field if it's non-nil, zero value otherwise
and a boolean to check if the value has been set.

### SetName

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) SetName(v string)`

SetName sets Name field to given value.

### HasName

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) HasName() bool`

HasName returns a boolean if a field has been set.

### GetPolicies

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) GetPolicies() []TokenPolicy`

GetPolicies returns the Policies field if non-nil, zero value otherwise.

### GetPoliciesOk

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) GetPoliciesOk() (*[]TokenPolicy, bool)`

GetPoliciesOk returns a tuple with the Policies field if it's non-nil, zero value otherwise
and a boolean to check if the value has been set.

### SetPolicies

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) SetPolicies(v []TokenPolicy)`

SetPolicies sets Policies field to given value.

### HasPolicies

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) HasPolicies() bool`

HasPolicies returns a boolean if a field has been set.

### GetRateLimitPolicy

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) GetRateLimitPolicy() RateLimitPolicy`

GetRateLimitPolicy returns the RateLimitPolicy field if non-nil, zero value otherwise.

### GetRateLimitPolicyOk

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) GetRateLimitPolicyOk() (*RateLimitPolicy, bool)`

GetRateLimitPolicyOk returns a tuple with the RateLimitPolicy field if it's non-nil, zero value otherwise
and a boolean to check if the value has been set.

### SetRateLimitPolicy

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) SetRateLimitPolicy(v RateLimitPolicy)`

SetRateLimitPolicy sets RateLimitPolicy field to given value.

### HasRateLimitPolicy

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) HasRateLimitPolicy() bool`

HasRateLimitPolicy returns a boolean if a field has been set.

### GetRevocationDescription

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) GetRevocationDescription() string`

GetRevocationDescription returns the RevocationDescription field if non-nil, zero value otherwise.

### GetRevocationDescriptionOk

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) GetRevocationDescriptionOk() (*string, bool)`

GetRevocationDescriptionOk returns a tuple with the RevocationDescription field if it's non-nil, zero value otherwise
and a boolean to check if the value has been set.

### SetRevocationDescription

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) SetRevocationDescription(v string)`

SetRevocationDescription sets RevocationDescription field to given value.

### HasRevocationDescription

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) HasRevocationDescription() bool`

HasRevocationDescription returns a boolean if a field has been set.

### GetRevocationReason

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) GetRevocationReason() RevocationReason`

GetRevocationReason returns the RevocationReason field if non-nil, zero value otherwise.

### GetRevocationReasonOk

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) GetRevocationReasonOk() (*RevocationReason, bool)`

GetRevocationReasonOk returns a tuple with the RevocationReason field if it's non-nil, zero value otherwise
and a boolean to check if the value has been set.

### SetRevocationReason

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) SetRevocationReason(v RevocationReason)`

SetRevocationReason sets RevocationReason field to given value.

### HasRevocationReason

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) HasRevocationReason() bool`

HasRevocationReason returns a boolean if a field has been set.

### GetScopes

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) GetScopes() []string`

GetScopes returns the Scopes field if non-nil, zero value otherwise.

### GetScopesOk

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) GetScopesOk() (*[]string, bool)`

GetScopesOk returns a tuple with the Scopes field if it's non-nil, zero value otherwise
and a boolean to check if the value has been set.

### SetScopes

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) SetScopes(v []string)`

SetScopes sets Scopes field to given value.

### HasScopes

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) HasScopes() bool`

HasScopes returns a boolean if a field has been set.

### GetStatus

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) GetStatus() KeyStatus`

GetStatus returns the Status field if non-nil, zero value otherwise.

### GetStatusOk

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) GetStatusOk() (*KeyStatus, bool)`

GetStatusOk returns a tuple with the Status field if it's non-nil, zero value otherwise
and a boolean to check if the value has been set.

### SetStatus

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) SetStatus(v KeyStatus)`

SetStatus sets Status field to given value.

### HasStatus

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) HasStatus() bool`

HasStatus returns a boolean if a field has been set.

### GetTokenKind

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) GetTokenKind() TokenKind`

GetTokenKind returns the TokenKind field if non-nil, zero value otherwise.

### GetTokenKindOk

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) GetTokenKindOk() (*TokenKind, bool)`

GetTokenKindOk returns a tuple with the TokenKind field if it's non-nil, zero value otherwise
and a boolean to check if the value has been set.

### SetTokenKind

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) SetTokenKind(v TokenKind)`

SetTokenKind sets TokenKind field to given value.

### HasTokenKind

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) HasTokenKind() bool`

HasTokenKind returns a boolean if a field has been set.

### GetUpdateTime

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) GetUpdateTime() time.Time`

GetUpdateTime returns the UpdateTime field if non-nil, zero value otherwise.

### GetUpdateTimeOk

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) GetUpdateTimeOk() (*time.Time, bool)`

GetUpdateTimeOk returns a tuple with the UpdateTime field if it's non-nil, zero value otherwise
and a boolean to check if the value has been set.

### SetUpdateTime

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) SetUpdateTime(v time.Time)`

SetUpdateTime sets UpdateTime field to given value.

### HasUpdateTime

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) HasUpdateTime() bool`

HasUpdateTime returns a boolean if a field has been set.

### GetVisibility

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) GetVisibility() KeyVisibility`

GetVisibility returns the Visibility field if non-nil, zero value otherwise.

### GetVisibilityOk

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) GetVisibilityOk() (*KeyVisibility, bool)`

GetVisibilityOk returns a tuple with the Visibility field if it's non-nil, zero value otherwise
and a boolean to check if the value has been set.

### SetVisibility

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) SetVisibility(v KeyVisibility)`

SetVisibility sets Visibility field to given value.

### HasVisibility

`func (o *AdminUpdateIssuedApiKeyBodyIssuedApiKey) HasVisibility() bool`

HasVisibility returns a boolean if a field has been set.


[[Back to Model list]](../README.md#documentation-for-models) [[Back to API list]](../README.md#documentation-for-api-endpoints) [[Back to README]](../README.md)


