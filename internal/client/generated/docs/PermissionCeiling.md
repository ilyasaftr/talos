# PermissionCeiling

## Properties

Name | Type | Description | Notes
------------ | ------------- | ------------- | -------------
**AllowNeverExpire** | Pointer to **bool** |  | [optional] 
**Policies** | Pointer to [**[]TokenPolicy**](TokenPolicy.md) |  | [optional] 

## Methods

### NewPermissionCeiling

`func NewPermissionCeiling() *PermissionCeiling`

NewPermissionCeiling instantiates a new PermissionCeiling object
This constructor will assign default values to properties that have it defined,
and makes sure properties required by API are set, but the set of arguments
will change when the set of required properties is changed

### NewPermissionCeilingWithDefaults

`func NewPermissionCeilingWithDefaults() *PermissionCeiling`

NewPermissionCeilingWithDefaults instantiates a new PermissionCeiling object
This constructor will only assign default values to properties that have it defined,
but it doesn't guarantee that properties required by API are set

### GetAllowNeverExpire

`func (o *PermissionCeiling) GetAllowNeverExpire() bool`

GetAllowNeverExpire returns the AllowNeverExpire field if non-nil, zero value otherwise.

### GetAllowNeverExpireOk

`func (o *PermissionCeiling) GetAllowNeverExpireOk() (*bool, bool)`

GetAllowNeverExpireOk returns a tuple with the AllowNeverExpire field if it's non-nil, zero value otherwise
and a boolean to check if the value has been set.

### SetAllowNeverExpire

`func (o *PermissionCeiling) SetAllowNeverExpire(v bool)`

SetAllowNeverExpire sets AllowNeverExpire field to given value.

### HasAllowNeverExpire

`func (o *PermissionCeiling) HasAllowNeverExpire() bool`

HasAllowNeverExpire returns a boolean if a field has been set.

### GetPolicies

`func (o *PermissionCeiling) GetPolicies() []TokenPolicy`

GetPolicies returns the Policies field if non-nil, zero value otherwise.

### GetPoliciesOk

`func (o *PermissionCeiling) GetPoliciesOk() (*[]TokenPolicy, bool)`

GetPoliciesOk returns a tuple with the Policies field if it's non-nil, zero value otherwise
and a boolean to check if the value has been set.

### SetPolicies

`func (o *PermissionCeiling) SetPolicies(v []TokenPolicy)`

SetPolicies sets Policies field to given value.

### HasPolicies

`func (o *PermissionCeiling) HasPolicies() bool`

HasPolicies returns a boolean if a field has been set.


[[Back to Model list]](../README.md#documentation-for-models) [[Back to API list]](../README.md#documentation-for-api-endpoints) [[Back to README]](../README.md)


