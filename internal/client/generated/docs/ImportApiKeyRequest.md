# ImportApiKeyRequest

## Properties

Name | Type | Description | Notes
------------ | ------------- | ------------- | -------------
**ActorId** | Pointer to **string** | actor_id is the identifier of the entity that owns this imported key. Required so every imported key is traceable to an actor for revocation and audit queries. | [optional] 
**Ceiling** | Pointer to [**PermissionCeiling**](PermissionCeiling.md) |  | [optional] 
**CreatorEmail** | Pointer to **string** |  | [optional] 
**CreatorId** | Pointer to **string** |  | [optional] 
**CreatorName** | Pointer to **string** |  | [optional] 
**IpRestriction** | Pointer to [**IPRestriction**](IPRestriction.md) |  | [optional] 
**Metadata** | Pointer to **map[string]interface{}** | metadata is a free-form JSON object for caller-defined attributes (e.g., source, environment, tags). Values may be strings, numbers, booleans, arrays, objects, or null. Total serialized size is capped at 4KB. AIP-148 metadata field. | [optional] 
**Name** | Pointer to **string** |  | [optional] 
**NeverExpireAcknowledged** | Pointer to **bool** |  | [optional] 
**Policies** | Pointer to [**[]TokenPolicy**](TokenPolicy.md) |  | [optional] 
**RateLimitPolicy** | Pointer to [**RateLimitPolicy**](RateLimitPolicy.md) |  | [optional] 
**RawKey** | Pointer to **string** |  | [optional] 
**RequestId** | Pointer to **string** |  | [optional] 
**Scopes** | Pointer to **[]string** |  | [optional] 
**TokenKind** | Pointer to [**TokenKind**](TokenKind.md) |  | [optional] [default to TOKENKIND_TOKEN_KIND_UNSPECIFIED]
**Ttl** | Pointer to **string** | ttl sets the expiry as a duration from now. Encoded as a google.protobuf.Duration (string ending in \&quot;s\&quot;, e.g. \&quot;3600s\&quot;). Accepted bounds: 1s to 315360000s (~10 years). If unset, the project default TTL (&#x60;credentials.api_keys.default_ttl&#x60;) applies. An explicit &#x60;0s&#x60; means the imported key never expires and requires never_expire_acknowledged&#x3D;true (same semantics as IssueApiKeyRequest). For convenience, the server also accepts Go-style duration strings (\&quot;24h\&quot;, \&quot;30m\&quot;, \&quot;1h30m\&quot;) and an extended unit set (\&quot;1d\&quot;, \&quot;1w\&quot;, \&quot;1mo\&quot;, \&quot;1y\&quot;; approximations: 1mo &#x3D; 30d, 1y &#x3D; 365d). Clients should prefer the standard Duration encoding for portability. | [optional] 
**Visibility** | Pointer to [**KeyVisibility**](KeyVisibility.md) |  | [optional] [default to KEYVISIBILITY_KEY_VISIBILITY_UNSPECIFIED]

## Methods

### NewImportApiKeyRequest

`func NewImportApiKeyRequest() *ImportApiKeyRequest`

NewImportApiKeyRequest instantiates a new ImportApiKeyRequest object
This constructor will assign default values to properties that have it defined,
and makes sure properties required by API are set, but the set of arguments
will change when the set of required properties is changed

### NewImportApiKeyRequestWithDefaults

`func NewImportApiKeyRequestWithDefaults() *ImportApiKeyRequest`

NewImportApiKeyRequestWithDefaults instantiates a new ImportApiKeyRequest object
This constructor will only assign default values to properties that have it defined,
but it doesn't guarantee that properties required by API are set

### GetActorId

`func (o *ImportApiKeyRequest) GetActorId() string`

GetActorId returns the ActorId field if non-nil, zero value otherwise.

### GetActorIdOk

`func (o *ImportApiKeyRequest) GetActorIdOk() (*string, bool)`

GetActorIdOk returns a tuple with the ActorId field if it's non-nil, zero value otherwise
and a boolean to check if the value has been set.

### SetActorId

`func (o *ImportApiKeyRequest) SetActorId(v string)`

SetActorId sets ActorId field to given value.

### HasActorId

`func (o *ImportApiKeyRequest) HasActorId() bool`

HasActorId returns a boolean if a field has been set.

### GetCeiling

`func (o *ImportApiKeyRequest) GetCeiling() PermissionCeiling`

GetCeiling returns the Ceiling field if non-nil, zero value otherwise.

### GetCeilingOk

`func (o *ImportApiKeyRequest) GetCeilingOk() (*PermissionCeiling, bool)`

GetCeilingOk returns a tuple with the Ceiling field if it's non-nil, zero value otherwise
and a boolean to check if the value has been set.

### SetCeiling

`func (o *ImportApiKeyRequest) SetCeiling(v PermissionCeiling)`

SetCeiling sets Ceiling field to given value.

### HasCeiling

`func (o *ImportApiKeyRequest) HasCeiling() bool`

HasCeiling returns a boolean if a field has been set.

### GetCreatorEmail

`func (o *ImportApiKeyRequest) GetCreatorEmail() string`

GetCreatorEmail returns the CreatorEmail field if non-nil, zero value otherwise.

### GetCreatorEmailOk

`func (o *ImportApiKeyRequest) GetCreatorEmailOk() (*string, bool)`

GetCreatorEmailOk returns a tuple with the CreatorEmail field if it's non-nil, zero value otherwise
and a boolean to check if the value has been set.

### SetCreatorEmail

`func (o *ImportApiKeyRequest) SetCreatorEmail(v string)`

SetCreatorEmail sets CreatorEmail field to given value.

### HasCreatorEmail

`func (o *ImportApiKeyRequest) HasCreatorEmail() bool`

HasCreatorEmail returns a boolean if a field has been set.

### GetCreatorId

`func (o *ImportApiKeyRequest) GetCreatorId() string`

GetCreatorId returns the CreatorId field if non-nil, zero value otherwise.

### GetCreatorIdOk

`func (o *ImportApiKeyRequest) GetCreatorIdOk() (*string, bool)`

GetCreatorIdOk returns a tuple with the CreatorId field if it's non-nil, zero value otherwise
and a boolean to check if the value has been set.

### SetCreatorId

`func (o *ImportApiKeyRequest) SetCreatorId(v string)`

SetCreatorId sets CreatorId field to given value.

### HasCreatorId

`func (o *ImportApiKeyRequest) HasCreatorId() bool`

HasCreatorId returns a boolean if a field has been set.

### GetCreatorName

`func (o *ImportApiKeyRequest) GetCreatorName() string`

GetCreatorName returns the CreatorName field if non-nil, zero value otherwise.

### GetCreatorNameOk

`func (o *ImportApiKeyRequest) GetCreatorNameOk() (*string, bool)`

GetCreatorNameOk returns a tuple with the CreatorName field if it's non-nil, zero value otherwise
and a boolean to check if the value has been set.

### SetCreatorName

`func (o *ImportApiKeyRequest) SetCreatorName(v string)`

SetCreatorName sets CreatorName field to given value.

### HasCreatorName

`func (o *ImportApiKeyRequest) HasCreatorName() bool`

HasCreatorName returns a boolean if a field has been set.

### GetIpRestriction

`func (o *ImportApiKeyRequest) GetIpRestriction() IPRestriction`

GetIpRestriction returns the IpRestriction field if non-nil, zero value otherwise.

### GetIpRestrictionOk

`func (o *ImportApiKeyRequest) GetIpRestrictionOk() (*IPRestriction, bool)`

GetIpRestrictionOk returns a tuple with the IpRestriction field if it's non-nil, zero value otherwise
and a boolean to check if the value has been set.

### SetIpRestriction

`func (o *ImportApiKeyRequest) SetIpRestriction(v IPRestriction)`

SetIpRestriction sets IpRestriction field to given value.

### HasIpRestriction

`func (o *ImportApiKeyRequest) HasIpRestriction() bool`

HasIpRestriction returns a boolean if a field has been set.

### GetMetadata

`func (o *ImportApiKeyRequest) GetMetadata() map[string]interface{}`

GetMetadata returns the Metadata field if non-nil, zero value otherwise.

### GetMetadataOk

`func (o *ImportApiKeyRequest) GetMetadataOk() (*map[string]interface{}, bool)`

GetMetadataOk returns a tuple with the Metadata field if it's non-nil, zero value otherwise
and a boolean to check if the value has been set.

### SetMetadata

`func (o *ImportApiKeyRequest) SetMetadata(v map[string]interface{})`

SetMetadata sets Metadata field to given value.

### HasMetadata

`func (o *ImportApiKeyRequest) HasMetadata() bool`

HasMetadata returns a boolean if a field has been set.

### GetName

`func (o *ImportApiKeyRequest) GetName() string`

GetName returns the Name field if non-nil, zero value otherwise.

### GetNameOk

`func (o *ImportApiKeyRequest) GetNameOk() (*string, bool)`

GetNameOk returns a tuple with the Name field if it's non-nil, zero value otherwise
and a boolean to check if the value has been set.

### SetName

`func (o *ImportApiKeyRequest) SetName(v string)`

SetName sets Name field to given value.

### HasName

`func (o *ImportApiKeyRequest) HasName() bool`

HasName returns a boolean if a field has been set.

### GetNeverExpireAcknowledged

`func (o *ImportApiKeyRequest) GetNeverExpireAcknowledged() bool`

GetNeverExpireAcknowledged returns the NeverExpireAcknowledged field if non-nil, zero value otherwise.

### GetNeverExpireAcknowledgedOk

`func (o *ImportApiKeyRequest) GetNeverExpireAcknowledgedOk() (*bool, bool)`

GetNeverExpireAcknowledgedOk returns a tuple with the NeverExpireAcknowledged field if it's non-nil, zero value otherwise
and a boolean to check if the value has been set.

### SetNeverExpireAcknowledged

`func (o *ImportApiKeyRequest) SetNeverExpireAcknowledged(v bool)`

SetNeverExpireAcknowledged sets NeverExpireAcknowledged field to given value.

### HasNeverExpireAcknowledged

`func (o *ImportApiKeyRequest) HasNeverExpireAcknowledged() bool`

HasNeverExpireAcknowledged returns a boolean if a field has been set.

### GetPolicies

`func (o *ImportApiKeyRequest) GetPolicies() []TokenPolicy`

GetPolicies returns the Policies field if non-nil, zero value otherwise.

### GetPoliciesOk

`func (o *ImportApiKeyRequest) GetPoliciesOk() (*[]TokenPolicy, bool)`

GetPoliciesOk returns a tuple with the Policies field if it's non-nil, zero value otherwise
and a boolean to check if the value has been set.

### SetPolicies

`func (o *ImportApiKeyRequest) SetPolicies(v []TokenPolicy)`

SetPolicies sets Policies field to given value.

### HasPolicies

`func (o *ImportApiKeyRequest) HasPolicies() bool`

HasPolicies returns a boolean if a field has been set.

### GetRateLimitPolicy

`func (o *ImportApiKeyRequest) GetRateLimitPolicy() RateLimitPolicy`

GetRateLimitPolicy returns the RateLimitPolicy field if non-nil, zero value otherwise.

### GetRateLimitPolicyOk

`func (o *ImportApiKeyRequest) GetRateLimitPolicyOk() (*RateLimitPolicy, bool)`

GetRateLimitPolicyOk returns a tuple with the RateLimitPolicy field if it's non-nil, zero value otherwise
and a boolean to check if the value has been set.

### SetRateLimitPolicy

`func (o *ImportApiKeyRequest) SetRateLimitPolicy(v RateLimitPolicy)`

SetRateLimitPolicy sets RateLimitPolicy field to given value.

### HasRateLimitPolicy

`func (o *ImportApiKeyRequest) HasRateLimitPolicy() bool`

HasRateLimitPolicy returns a boolean if a field has been set.

### GetRawKey

`func (o *ImportApiKeyRequest) GetRawKey() string`

GetRawKey returns the RawKey field if non-nil, zero value otherwise.

### GetRawKeyOk

`func (o *ImportApiKeyRequest) GetRawKeyOk() (*string, bool)`

GetRawKeyOk returns a tuple with the RawKey field if it's non-nil, zero value otherwise
and a boolean to check if the value has been set.

### SetRawKey

`func (o *ImportApiKeyRequest) SetRawKey(v string)`

SetRawKey sets RawKey field to given value.

### HasRawKey

`func (o *ImportApiKeyRequest) HasRawKey() bool`

HasRawKey returns a boolean if a field has been set.

### GetRequestId

`func (o *ImportApiKeyRequest) GetRequestId() string`

GetRequestId returns the RequestId field if non-nil, zero value otherwise.

### GetRequestIdOk

`func (o *ImportApiKeyRequest) GetRequestIdOk() (*string, bool)`

GetRequestIdOk returns a tuple with the RequestId field if it's non-nil, zero value otherwise
and a boolean to check if the value has been set.

### SetRequestId

`func (o *ImportApiKeyRequest) SetRequestId(v string)`

SetRequestId sets RequestId field to given value.

### HasRequestId

`func (o *ImportApiKeyRequest) HasRequestId() bool`

HasRequestId returns a boolean if a field has been set.

### GetScopes

`func (o *ImportApiKeyRequest) GetScopes() []string`

GetScopes returns the Scopes field if non-nil, zero value otherwise.

### GetScopesOk

`func (o *ImportApiKeyRequest) GetScopesOk() (*[]string, bool)`

GetScopesOk returns a tuple with the Scopes field if it's non-nil, zero value otherwise
and a boolean to check if the value has been set.

### SetScopes

`func (o *ImportApiKeyRequest) SetScopes(v []string)`

SetScopes sets Scopes field to given value.

### HasScopes

`func (o *ImportApiKeyRequest) HasScopes() bool`

HasScopes returns a boolean if a field has been set.

### GetTokenKind

`func (o *ImportApiKeyRequest) GetTokenKind() TokenKind`

GetTokenKind returns the TokenKind field if non-nil, zero value otherwise.

### GetTokenKindOk

`func (o *ImportApiKeyRequest) GetTokenKindOk() (*TokenKind, bool)`

GetTokenKindOk returns a tuple with the TokenKind field if it's non-nil, zero value otherwise
and a boolean to check if the value has been set.

### SetTokenKind

`func (o *ImportApiKeyRequest) SetTokenKind(v TokenKind)`

SetTokenKind sets TokenKind field to given value.

### HasTokenKind

`func (o *ImportApiKeyRequest) HasTokenKind() bool`

HasTokenKind returns a boolean if a field has been set.

### GetTtl

`func (o *ImportApiKeyRequest) GetTtl() string`

GetTtl returns the Ttl field if non-nil, zero value otherwise.

### GetTtlOk

`func (o *ImportApiKeyRequest) GetTtlOk() (*string, bool)`

GetTtlOk returns a tuple with the Ttl field if it's non-nil, zero value otherwise
and a boolean to check if the value has been set.

### SetTtl

`func (o *ImportApiKeyRequest) SetTtl(v string)`

SetTtl sets Ttl field to given value.

### HasTtl

`func (o *ImportApiKeyRequest) HasTtl() bool`

HasTtl returns a boolean if a field has been set.

### GetVisibility

`func (o *ImportApiKeyRequest) GetVisibility() KeyVisibility`

GetVisibility returns the Visibility field if non-nil, zero value otherwise.

### GetVisibilityOk

`func (o *ImportApiKeyRequest) GetVisibilityOk() (*KeyVisibility, bool)`

GetVisibilityOk returns a tuple with the Visibility field if it's non-nil, zero value otherwise
and a boolean to check if the value has been set.

### SetVisibility

`func (o *ImportApiKeyRequest) SetVisibility(v KeyVisibility)`

SetVisibility sets Visibility field to given value.

### HasVisibility

`func (o *ImportApiKeyRequest) HasVisibility() bool`

HasVisibility returns a boolean if a field has been set.


[[Back to Model list]](../README.md#documentation-for-models) [[Back to API list]](../README.md#documentation-for-api-endpoints) [[Back to README]](../README.md)


