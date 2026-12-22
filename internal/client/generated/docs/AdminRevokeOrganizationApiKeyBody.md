# AdminRevokeOrganizationApiKeyBody

## Properties

Name | Type | Description | Notes
------------ | ------------- | ------------- | -------------
**CreatorId** | Pointer to **string** | Attribution for the audit event (the organization admin acting). | [optional] 
**Description** | Pointer to **string** |  | [optional] 
**Reason** | Pointer to [**RevocationReason**](RevocationReason.md) |  | [optional] [default to REVOCATIONREASON_REVOCATION_REASON_UNSPECIFIED]

## Methods

### NewAdminRevokeOrganizationApiKeyBody

`func NewAdminRevokeOrganizationApiKeyBody() *AdminRevokeOrganizationApiKeyBody`

NewAdminRevokeOrganizationApiKeyBody instantiates a new AdminRevokeOrganizationApiKeyBody object
This constructor will assign default values to properties that have it defined,
and makes sure properties required by API are set, but the set of arguments
will change when the set of required properties is changed

### NewAdminRevokeOrganizationApiKeyBodyWithDefaults

`func NewAdminRevokeOrganizationApiKeyBodyWithDefaults() *AdminRevokeOrganizationApiKeyBody`

NewAdminRevokeOrganizationApiKeyBodyWithDefaults instantiates a new AdminRevokeOrganizationApiKeyBody object
This constructor will only assign default values to properties that have it defined,
but it doesn't guarantee that properties required by API are set

### GetCreatorId

`func (o *AdminRevokeOrganizationApiKeyBody) GetCreatorId() string`

GetCreatorId returns the CreatorId field if non-nil, zero value otherwise.

### GetCreatorIdOk

`func (o *AdminRevokeOrganizationApiKeyBody) GetCreatorIdOk() (*string, bool)`

GetCreatorIdOk returns a tuple with the CreatorId field if it's non-nil, zero value otherwise
and a boolean to check if the value has been set.

### SetCreatorId

`func (o *AdminRevokeOrganizationApiKeyBody) SetCreatorId(v string)`

SetCreatorId sets CreatorId field to given value.

### HasCreatorId

`func (o *AdminRevokeOrganizationApiKeyBody) HasCreatorId() bool`

HasCreatorId returns a boolean if a field has been set.

### GetDescription

`func (o *AdminRevokeOrganizationApiKeyBody) GetDescription() string`

GetDescription returns the Description field if non-nil, zero value otherwise.

### GetDescriptionOk

`func (o *AdminRevokeOrganizationApiKeyBody) GetDescriptionOk() (*string, bool)`

GetDescriptionOk returns a tuple with the Description field if it's non-nil, zero value otherwise
and a boolean to check if the value has been set.

### SetDescription

`func (o *AdminRevokeOrganizationApiKeyBody) SetDescription(v string)`

SetDescription sets Description field to given value.

### HasDescription

`func (o *AdminRevokeOrganizationApiKeyBody) HasDescription() bool`

HasDescription returns a boolean if a field has been set.

### GetReason

`func (o *AdminRevokeOrganizationApiKeyBody) GetReason() RevocationReason`

GetReason returns the Reason field if non-nil, zero value otherwise.

### GetReasonOk

`func (o *AdminRevokeOrganizationApiKeyBody) GetReasonOk() (*RevocationReason, bool)`

GetReasonOk returns a tuple with the Reason field if it's non-nil, zero value otherwise
and a boolean to check if the value has been set.

### SetReason

`func (o *AdminRevokeOrganizationApiKeyBody) SetReason(v RevocationReason)`

SetReason sets Reason field to given value.

### HasReason

`func (o *AdminRevokeOrganizationApiKeyBody) HasReason() bool`

HasReason returns a boolean if a field has been set.


[[Back to Model list]](../README.md#documentation-for-models) [[Back to API list]](../README.md#documentation-for-api-endpoints) [[Back to README]](../README.md)


