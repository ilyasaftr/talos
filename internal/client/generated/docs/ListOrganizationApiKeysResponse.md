# ListOrganizationApiKeysResponse

## Properties

Name | Type | Description | Notes
------------ | ------------- | ------------- | -------------
**IssuedApiKeys** | Pointer to [**[]IssuedApiKey**](IssuedApiKey.md) |  | [optional] 
**NextPageToken** | Pointer to **string** |  | [optional] 

## Methods

### NewListOrganizationApiKeysResponse

`func NewListOrganizationApiKeysResponse() *ListOrganizationApiKeysResponse`

NewListOrganizationApiKeysResponse instantiates a new ListOrganizationApiKeysResponse object
This constructor will assign default values to properties that have it defined,
and makes sure properties required by API are set, but the set of arguments
will change when the set of required properties is changed

### NewListOrganizationApiKeysResponseWithDefaults

`func NewListOrganizationApiKeysResponseWithDefaults() *ListOrganizationApiKeysResponse`

NewListOrganizationApiKeysResponseWithDefaults instantiates a new ListOrganizationApiKeysResponse object
This constructor will only assign default values to properties that have it defined,
but it doesn't guarantee that properties required by API are set

### GetIssuedApiKeys

`func (o *ListOrganizationApiKeysResponse) GetIssuedApiKeys() []IssuedApiKey`

GetIssuedApiKeys returns the IssuedApiKeys field if non-nil, zero value otherwise.

### GetIssuedApiKeysOk

`func (o *ListOrganizationApiKeysResponse) GetIssuedApiKeysOk() (*[]IssuedApiKey, bool)`

GetIssuedApiKeysOk returns a tuple with the IssuedApiKeys field if it's non-nil, zero value otherwise
and a boolean to check if the value has been set.

### SetIssuedApiKeys

`func (o *ListOrganizationApiKeysResponse) SetIssuedApiKeys(v []IssuedApiKey)`

SetIssuedApiKeys sets IssuedApiKeys field to given value.

### HasIssuedApiKeys

`func (o *ListOrganizationApiKeysResponse) HasIssuedApiKeys() bool`

HasIssuedApiKeys returns a boolean if a field has been set.

### GetNextPageToken

`func (o *ListOrganizationApiKeysResponse) GetNextPageToken() string`

GetNextPageToken returns the NextPageToken field if non-nil, zero value otherwise.

### GetNextPageTokenOk

`func (o *ListOrganizationApiKeysResponse) GetNextPageTokenOk() (*string, bool)`

GetNextPageTokenOk returns a tuple with the NextPageToken field if it's non-nil, zero value otherwise
and a boolean to check if the value has been set.

### SetNextPageToken

`func (o *ListOrganizationApiKeysResponse) SetNextPageToken(v string)`

SetNextPageToken sets NextPageToken field to given value.

### HasNextPageToken

`func (o *ListOrganizationApiKeysResponse) HasNextPageToken() bool`

HasNextPageToken returns a boolean if a field has been set.


[[Back to Model list]](../README.md#documentation-for-models) [[Back to API list]](../README.md#documentation-for-api-endpoints) [[Back to README]](../README.md)


