# TokenPolicy

## Properties

Name | Type | Description | Notes
------------ | ------------- | ------------- | -------------
**OrganizationIds** | Pointer to **[]string** |  | [optional] 
**Permissions** | Pointer to **[]string** |  | [optional] 
**ResourceKind** | Pointer to **string** |  | [optional] 
**ServiceIds** | Pointer to **[]string** |  | [optional] 

## Methods

### NewTokenPolicy

`func NewTokenPolicy() *TokenPolicy`

NewTokenPolicy instantiates a new TokenPolicy object
This constructor will assign default values to properties that have it defined,
and makes sure properties required by API are set, but the set of arguments
will change when the set of required properties is changed

### NewTokenPolicyWithDefaults

`func NewTokenPolicyWithDefaults() *TokenPolicy`

NewTokenPolicyWithDefaults instantiates a new TokenPolicy object
This constructor will only assign default values to properties that have it defined,
but it doesn't guarantee that properties required by API are set

### GetOrganizationIds

`func (o *TokenPolicy) GetOrganizationIds() []string`

GetOrganizationIds returns the OrganizationIds field if non-nil, zero value otherwise.

### GetOrganizationIdsOk

`func (o *TokenPolicy) GetOrganizationIdsOk() (*[]string, bool)`

GetOrganizationIdsOk returns a tuple with the OrganizationIds field if it's non-nil, zero value otherwise
and a boolean to check if the value has been set.

### SetOrganizationIds

`func (o *TokenPolicy) SetOrganizationIds(v []string)`

SetOrganizationIds sets OrganizationIds field to given value.

### HasOrganizationIds

`func (o *TokenPolicy) HasOrganizationIds() bool`

HasOrganizationIds returns a boolean if a field has been set.

### GetPermissions

`func (o *TokenPolicy) GetPermissions() []string`

GetPermissions returns the Permissions field if non-nil, zero value otherwise.

### GetPermissionsOk

`func (o *TokenPolicy) GetPermissionsOk() (*[]string, bool)`

GetPermissionsOk returns a tuple with the Permissions field if it's non-nil, zero value otherwise
and a boolean to check if the value has been set.

### SetPermissions

`func (o *TokenPolicy) SetPermissions(v []string)`

SetPermissions sets Permissions field to given value.

### HasPermissions

`func (o *TokenPolicy) HasPermissions() bool`

HasPermissions returns a boolean if a field has been set.

### GetResourceKind

`func (o *TokenPolicy) GetResourceKind() string`

GetResourceKind returns the ResourceKind field if non-nil, zero value otherwise.

### GetResourceKindOk

`func (o *TokenPolicy) GetResourceKindOk() (*string, bool)`

GetResourceKindOk returns a tuple with the ResourceKind field if it's non-nil, zero value otherwise
and a boolean to check if the value has been set.

### SetResourceKind

`func (o *TokenPolicy) SetResourceKind(v string)`

SetResourceKind sets ResourceKind field to given value.

### HasResourceKind

`func (o *TokenPolicy) HasResourceKind() bool`

HasResourceKind returns a boolean if a field has been set.

### GetServiceIds

`func (o *TokenPolicy) GetServiceIds() []string`

GetServiceIds returns the ServiceIds field if non-nil, zero value otherwise.

### GetServiceIdsOk

`func (o *TokenPolicy) GetServiceIdsOk() (*[]string, bool)`

GetServiceIdsOk returns a tuple with the ServiceIds field if it's non-nil, zero value otherwise
and a boolean to check if the value has been set.

### SetServiceIds

`func (o *TokenPolicy) SetServiceIds(v []string)`

SetServiceIds sets ServiceIds field to given value.

### HasServiceIds

`func (o *TokenPolicy) HasServiceIds() bool`

HasServiceIds returns a boolean if a field has been set.


[[Back to Model list]](../README.md#documentation-for-models) [[Back to API list]](../README.md#documentation-for-api-endpoints) [[Back to README]](../README.md)


