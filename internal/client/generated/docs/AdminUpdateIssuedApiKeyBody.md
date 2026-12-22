# AdminUpdateIssuedApiKeyBody

## Properties

Name | Type | Description | Notes
------------ | ------------- | ------------- | -------------
**Ceiling** | Pointer to [**PermissionCeiling**](PermissionCeiling.md) |  | [optional] 
**IssuedApiKey** | Pointer to [**AdminUpdateIssuedApiKeyBodyIssuedApiKey**](AdminUpdateIssuedApiKeyBodyIssuedApiKey.md) |  | [optional] 
**NeverExpireAcknowledged** | Pointer to **bool** | Required when update_mask clears expire_time (never-expire). | [optional] 
**UpdateMask** | Pointer to **string** | The list of fields to update. See AIP-134. | [optional] 

## Methods

### NewAdminUpdateIssuedApiKeyBody

`func NewAdminUpdateIssuedApiKeyBody() *AdminUpdateIssuedApiKeyBody`

NewAdminUpdateIssuedApiKeyBody instantiates a new AdminUpdateIssuedApiKeyBody object
This constructor will assign default values to properties that have it defined,
and makes sure properties required by API are set, but the set of arguments
will change when the set of required properties is changed

### NewAdminUpdateIssuedApiKeyBodyWithDefaults

`func NewAdminUpdateIssuedApiKeyBodyWithDefaults() *AdminUpdateIssuedApiKeyBody`

NewAdminUpdateIssuedApiKeyBodyWithDefaults instantiates a new AdminUpdateIssuedApiKeyBody object
This constructor will only assign default values to properties that have it defined,
but it doesn't guarantee that properties required by API are set

### GetCeiling

`func (o *AdminUpdateIssuedApiKeyBody) GetCeiling() PermissionCeiling`

GetCeiling returns the Ceiling field if non-nil, zero value otherwise.

### GetCeilingOk

`func (o *AdminUpdateIssuedApiKeyBody) GetCeilingOk() (*PermissionCeiling, bool)`

GetCeilingOk returns a tuple with the Ceiling field if it's non-nil, zero value otherwise
and a boolean to check if the value has been set.

### SetCeiling

`func (o *AdminUpdateIssuedApiKeyBody) SetCeiling(v PermissionCeiling)`

SetCeiling sets Ceiling field to given value.

### HasCeiling

`func (o *AdminUpdateIssuedApiKeyBody) HasCeiling() bool`

HasCeiling returns a boolean if a field has been set.

### GetIssuedApiKey

`func (o *AdminUpdateIssuedApiKeyBody) GetIssuedApiKey() AdminUpdateIssuedApiKeyBodyIssuedApiKey`

GetIssuedApiKey returns the IssuedApiKey field if non-nil, zero value otherwise.

### GetIssuedApiKeyOk

`func (o *AdminUpdateIssuedApiKeyBody) GetIssuedApiKeyOk() (*AdminUpdateIssuedApiKeyBodyIssuedApiKey, bool)`

GetIssuedApiKeyOk returns a tuple with the IssuedApiKey field if it's non-nil, zero value otherwise
and a boolean to check if the value has been set.

### SetIssuedApiKey

`func (o *AdminUpdateIssuedApiKeyBody) SetIssuedApiKey(v AdminUpdateIssuedApiKeyBodyIssuedApiKey)`

SetIssuedApiKey sets IssuedApiKey field to given value.

### HasIssuedApiKey

`func (o *AdminUpdateIssuedApiKeyBody) HasIssuedApiKey() bool`

HasIssuedApiKey returns a boolean if a field has been set.

### GetNeverExpireAcknowledged

`func (o *AdminUpdateIssuedApiKeyBody) GetNeverExpireAcknowledged() bool`

GetNeverExpireAcknowledged returns the NeverExpireAcknowledged field if non-nil, zero value otherwise.

### GetNeverExpireAcknowledgedOk

`func (o *AdminUpdateIssuedApiKeyBody) GetNeverExpireAcknowledgedOk() (*bool, bool)`

GetNeverExpireAcknowledgedOk returns a tuple with the NeverExpireAcknowledged field if it's non-nil, zero value otherwise
and a boolean to check if the value has been set.

### SetNeverExpireAcknowledged

`func (o *AdminUpdateIssuedApiKeyBody) SetNeverExpireAcknowledged(v bool)`

SetNeverExpireAcknowledged sets NeverExpireAcknowledged field to given value.

### HasNeverExpireAcknowledged

`func (o *AdminUpdateIssuedApiKeyBody) HasNeverExpireAcknowledged() bool`

HasNeverExpireAcknowledged returns a boolean if a field has been set.

### GetUpdateMask

`func (o *AdminUpdateIssuedApiKeyBody) GetUpdateMask() string`

GetUpdateMask returns the UpdateMask field if non-nil, zero value otherwise.

### GetUpdateMaskOk

`func (o *AdminUpdateIssuedApiKeyBody) GetUpdateMaskOk() (*string, bool)`

GetUpdateMaskOk returns a tuple with the UpdateMask field if it's non-nil, zero value otherwise
and a boolean to check if the value has been set.

### SetUpdateMask

`func (o *AdminUpdateIssuedApiKeyBody) SetUpdateMask(v string)`

SetUpdateMask sets UpdateMask field to given value.

### HasUpdateMask

`func (o *AdminUpdateIssuedApiKeyBody) HasUpdateMask() bool`

HasUpdateMask returns a boolean if a field has been set.


[[Back to Model list]](../README.md#documentation-for-models) [[Back to API list]](../README.md#documentation-for-api-endpoints) [[Back to README]](../README.md)


