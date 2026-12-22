# AdminRotateIssuedApiKeyBody

## Properties

Name | Type | Description | Notes
------------ | ------------- | ------------- | -------------
**Ceiling** | Pointer to [**PermissionCeiling**](PermissionCeiling.md) |  | [optional] 
**CreatorEmail** | Pointer to **string** |  | [optional] 
**CreatorId** | Pointer to **string** |  | [optional] 
**CreatorName** | Pointer to **string** |  | [optional] 
**IpRestriction** | Pointer to [**IPRestriction**](IPRestriction.md) |  | [optional] 
**Metadata** | Pointer to **map[string]interface{}** | metadata for the new API key. Absent (nil) inherits from the old key; present (including empty Struct) overrides. | [optional] 
**Name** | Pointer to **string** | name for the new API key. Absent (HasName() &#x3D;&#x3D; false) inherits from the old key; present (including empty string) overrides. | [optional] 
**NeverExpireAcknowledged** | Pointer to **bool** |  | [optional] 
**Policies** | Pointer to [**[]TokenPolicy**](TokenPolicy.md) |  | [optional] 
**RateLimitPolicy** | Pointer to [**RateLimitPolicy**](RateLimitPolicy.md) |  | [optional] 
**Scopes** | Pointer to **[]string** | scopes for the new API key. Absent (nil slice) inherits from the old key; present (including empty list) overrides. | [optional] 
**Ttl** | Pointer to **string** | ttl for the new key. Absent inherits the old key&#39;s absolute expire_time; present sets expiry to now+ttl, so expiry is editable on roll. Explicit 0s means never-expire and requires never_expire_acknowledged&#x3D;true. | [optional] 
**Visibility** | Pointer to [**KeyVisibility**](KeyVisibility.md) |  | [optional] [default to KEYVISIBILITY_KEY_VISIBILITY_UNSPECIFIED]

## Methods

### NewAdminRotateIssuedApiKeyBody

`func NewAdminRotateIssuedApiKeyBody() *AdminRotateIssuedApiKeyBody`

NewAdminRotateIssuedApiKeyBody instantiates a new AdminRotateIssuedApiKeyBody object
This constructor will assign default values to properties that have it defined,
and makes sure properties required by API are set, but the set of arguments
will change when the set of required properties is changed

### NewAdminRotateIssuedApiKeyBodyWithDefaults

`func NewAdminRotateIssuedApiKeyBodyWithDefaults() *AdminRotateIssuedApiKeyBody`

NewAdminRotateIssuedApiKeyBodyWithDefaults instantiates a new AdminRotateIssuedApiKeyBody object
This constructor will only assign default values to properties that have it defined,
but it doesn't guarantee that properties required by API are set

### GetCeiling

`func (o *AdminRotateIssuedApiKeyBody) GetCeiling() PermissionCeiling`

GetCeiling returns the Ceiling field if non-nil, zero value otherwise.

### GetCeilingOk

`func (o *AdminRotateIssuedApiKeyBody) GetCeilingOk() (*PermissionCeiling, bool)`

GetCeilingOk returns a tuple with the Ceiling field if it's non-nil, zero value otherwise
and a boolean to check if the value has been set.

### SetCeiling

`func (o *AdminRotateIssuedApiKeyBody) SetCeiling(v PermissionCeiling)`

SetCeiling sets Ceiling field to given value.

### HasCeiling

`func (o *AdminRotateIssuedApiKeyBody) HasCeiling() bool`

HasCeiling returns a boolean if a field has been set.

### GetCreatorEmail

`func (o *AdminRotateIssuedApiKeyBody) GetCreatorEmail() string`

GetCreatorEmail returns the CreatorEmail field if non-nil, zero value otherwise.

### GetCreatorEmailOk

`func (o *AdminRotateIssuedApiKeyBody) GetCreatorEmailOk() (*string, bool)`

GetCreatorEmailOk returns a tuple with the CreatorEmail field if it's non-nil, zero value otherwise
and a boolean to check if the value has been set.

### SetCreatorEmail

`func (o *AdminRotateIssuedApiKeyBody) SetCreatorEmail(v string)`

SetCreatorEmail sets CreatorEmail field to given value.

### HasCreatorEmail

`func (o *AdminRotateIssuedApiKeyBody) HasCreatorEmail() bool`

HasCreatorEmail returns a boolean if a field has been set.

### GetCreatorId

`func (o *AdminRotateIssuedApiKeyBody) GetCreatorId() string`

GetCreatorId returns the CreatorId field if non-nil, zero value otherwise.

### GetCreatorIdOk

`func (o *AdminRotateIssuedApiKeyBody) GetCreatorIdOk() (*string, bool)`

GetCreatorIdOk returns a tuple with the CreatorId field if it's non-nil, zero value otherwise
and a boolean to check if the value has been set.

### SetCreatorId

`func (o *AdminRotateIssuedApiKeyBody) SetCreatorId(v string)`

SetCreatorId sets CreatorId field to given value.

### HasCreatorId

`func (o *AdminRotateIssuedApiKeyBody) HasCreatorId() bool`

HasCreatorId returns a boolean if a field has been set.

### GetCreatorName

`func (o *AdminRotateIssuedApiKeyBody) GetCreatorName() string`

GetCreatorName returns the CreatorName field if non-nil, zero value otherwise.

### GetCreatorNameOk

`func (o *AdminRotateIssuedApiKeyBody) GetCreatorNameOk() (*string, bool)`

GetCreatorNameOk returns a tuple with the CreatorName field if it's non-nil, zero value otherwise
and a boolean to check if the value has been set.

### SetCreatorName

`func (o *AdminRotateIssuedApiKeyBody) SetCreatorName(v string)`

SetCreatorName sets CreatorName field to given value.

### HasCreatorName

`func (o *AdminRotateIssuedApiKeyBody) HasCreatorName() bool`

HasCreatorName returns a boolean if a field has been set.

### GetIpRestriction

`func (o *AdminRotateIssuedApiKeyBody) GetIpRestriction() IPRestriction`

GetIpRestriction returns the IpRestriction field if non-nil, zero value otherwise.

### GetIpRestrictionOk

`func (o *AdminRotateIssuedApiKeyBody) GetIpRestrictionOk() (*IPRestriction, bool)`

GetIpRestrictionOk returns a tuple with the IpRestriction field if it's non-nil, zero value otherwise
and a boolean to check if the value has been set.

### SetIpRestriction

`func (o *AdminRotateIssuedApiKeyBody) SetIpRestriction(v IPRestriction)`

SetIpRestriction sets IpRestriction field to given value.

### HasIpRestriction

`func (o *AdminRotateIssuedApiKeyBody) HasIpRestriction() bool`

HasIpRestriction returns a boolean if a field has been set.

### GetMetadata

`func (o *AdminRotateIssuedApiKeyBody) GetMetadata() map[string]interface{}`

GetMetadata returns the Metadata field if non-nil, zero value otherwise.

### GetMetadataOk

`func (o *AdminRotateIssuedApiKeyBody) GetMetadataOk() (*map[string]interface{}, bool)`

GetMetadataOk returns a tuple with the Metadata field if it's non-nil, zero value otherwise
and a boolean to check if the value has been set.

### SetMetadata

`func (o *AdminRotateIssuedApiKeyBody) SetMetadata(v map[string]interface{})`

SetMetadata sets Metadata field to given value.

### HasMetadata

`func (o *AdminRotateIssuedApiKeyBody) HasMetadata() bool`

HasMetadata returns a boolean if a field has been set.

### GetName

`func (o *AdminRotateIssuedApiKeyBody) GetName() string`

GetName returns the Name field if non-nil, zero value otherwise.

### GetNameOk

`func (o *AdminRotateIssuedApiKeyBody) GetNameOk() (*string, bool)`

GetNameOk returns a tuple with the Name field if it's non-nil, zero value otherwise
and a boolean to check if the value has been set.

### SetName

`func (o *AdminRotateIssuedApiKeyBody) SetName(v string)`

SetName sets Name field to given value.

### HasName

`func (o *AdminRotateIssuedApiKeyBody) HasName() bool`

HasName returns a boolean if a field has been set.

### GetNeverExpireAcknowledged

`func (o *AdminRotateIssuedApiKeyBody) GetNeverExpireAcknowledged() bool`

GetNeverExpireAcknowledged returns the NeverExpireAcknowledged field if non-nil, zero value otherwise.

### GetNeverExpireAcknowledgedOk

`func (o *AdminRotateIssuedApiKeyBody) GetNeverExpireAcknowledgedOk() (*bool, bool)`

GetNeverExpireAcknowledgedOk returns a tuple with the NeverExpireAcknowledged field if it's non-nil, zero value otherwise
and a boolean to check if the value has been set.

### SetNeverExpireAcknowledged

`func (o *AdminRotateIssuedApiKeyBody) SetNeverExpireAcknowledged(v bool)`

SetNeverExpireAcknowledged sets NeverExpireAcknowledged field to given value.

### HasNeverExpireAcknowledged

`func (o *AdminRotateIssuedApiKeyBody) HasNeverExpireAcknowledged() bool`

HasNeverExpireAcknowledged returns a boolean if a field has been set.

### GetPolicies

`func (o *AdminRotateIssuedApiKeyBody) GetPolicies() []TokenPolicy`

GetPolicies returns the Policies field if non-nil, zero value otherwise.

### GetPoliciesOk

`func (o *AdminRotateIssuedApiKeyBody) GetPoliciesOk() (*[]TokenPolicy, bool)`

GetPoliciesOk returns a tuple with the Policies field if it's non-nil, zero value otherwise
and a boolean to check if the value has been set.

### SetPolicies

`func (o *AdminRotateIssuedApiKeyBody) SetPolicies(v []TokenPolicy)`

SetPolicies sets Policies field to given value.

### HasPolicies

`func (o *AdminRotateIssuedApiKeyBody) HasPolicies() bool`

HasPolicies returns a boolean if a field has been set.

### GetRateLimitPolicy

`func (o *AdminRotateIssuedApiKeyBody) GetRateLimitPolicy() RateLimitPolicy`

GetRateLimitPolicy returns the RateLimitPolicy field if non-nil, zero value otherwise.

### GetRateLimitPolicyOk

`func (o *AdminRotateIssuedApiKeyBody) GetRateLimitPolicyOk() (*RateLimitPolicy, bool)`

GetRateLimitPolicyOk returns a tuple with the RateLimitPolicy field if it's non-nil, zero value otherwise
and a boolean to check if the value has been set.

### SetRateLimitPolicy

`func (o *AdminRotateIssuedApiKeyBody) SetRateLimitPolicy(v RateLimitPolicy)`

SetRateLimitPolicy sets RateLimitPolicy field to given value.

### HasRateLimitPolicy

`func (o *AdminRotateIssuedApiKeyBody) HasRateLimitPolicy() bool`

HasRateLimitPolicy returns a boolean if a field has been set.

### GetScopes

`func (o *AdminRotateIssuedApiKeyBody) GetScopes() []string`

GetScopes returns the Scopes field if non-nil, zero value otherwise.

### GetScopesOk

`func (o *AdminRotateIssuedApiKeyBody) GetScopesOk() (*[]string, bool)`

GetScopesOk returns a tuple with the Scopes field if it's non-nil, zero value otherwise
and a boolean to check if the value has been set.

### SetScopes

`func (o *AdminRotateIssuedApiKeyBody) SetScopes(v []string)`

SetScopes sets Scopes field to given value.

### HasScopes

`func (o *AdminRotateIssuedApiKeyBody) HasScopes() bool`

HasScopes returns a boolean if a field has been set.

### GetTtl

`func (o *AdminRotateIssuedApiKeyBody) GetTtl() string`

GetTtl returns the Ttl field if non-nil, zero value otherwise.

### GetTtlOk

`func (o *AdminRotateIssuedApiKeyBody) GetTtlOk() (*string, bool)`

GetTtlOk returns a tuple with the Ttl field if it's non-nil, zero value otherwise
and a boolean to check if the value has been set.

### SetTtl

`func (o *AdminRotateIssuedApiKeyBody) SetTtl(v string)`

SetTtl sets Ttl field to given value.

### HasTtl

`func (o *AdminRotateIssuedApiKeyBody) HasTtl() bool`

HasTtl returns a boolean if a field has been set.

### GetVisibility

`func (o *AdminRotateIssuedApiKeyBody) GetVisibility() KeyVisibility`

GetVisibility returns the Visibility field if non-nil, zero value otherwise.

### GetVisibilityOk

`func (o *AdminRotateIssuedApiKeyBody) GetVisibilityOk() (*KeyVisibility, bool)`

GetVisibilityOk returns a tuple with the Visibility field if it's non-nil, zero value otherwise
and a boolean to check if the value has been set.

### SetVisibility

`func (o *AdminRotateIssuedApiKeyBody) SetVisibility(v KeyVisibility)`

SetVisibility sets Visibility field to given value.

### HasVisibility

`func (o *AdminRotateIssuedApiKeyBody) HasVisibility() bool`

HasVisibility returns a boolean if a field has been set.


[[Back to Model list]](../README.md#documentation-for-models) [[Back to API list]](../README.md#documentation-for-api-endpoints) [[Back to README]](../README.md)


