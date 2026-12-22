# VerifyApiKeyRequest

## Properties

Name | Type | Description | Notes
------------ | ------------- | ------------- | -------------
**ClientIp** | Pointer to **string** | Original caller IP for the token IP allowlist, supplied by the trusted internal verifier (core introspection). Honored only on the admin verify routes; IP-restricted tokens fail closed when it is absent. | [optional] 
**Credential** | Pointer to **string** |  | [optional] 

## Methods

### NewVerifyApiKeyRequest

`func NewVerifyApiKeyRequest() *VerifyApiKeyRequest`

NewVerifyApiKeyRequest instantiates a new VerifyApiKeyRequest object
This constructor will assign default values to properties that have it defined,
and makes sure properties required by API are set, but the set of arguments
will change when the set of required properties is changed

### NewVerifyApiKeyRequestWithDefaults

`func NewVerifyApiKeyRequestWithDefaults() *VerifyApiKeyRequest`

NewVerifyApiKeyRequestWithDefaults instantiates a new VerifyApiKeyRequest object
This constructor will only assign default values to properties that have it defined,
but it doesn't guarantee that properties required by API are set

### GetClientIp

`func (o *VerifyApiKeyRequest) GetClientIp() string`

GetClientIp returns the ClientIp field if non-nil, zero value otherwise.

### GetClientIpOk

`func (o *VerifyApiKeyRequest) GetClientIpOk() (*string, bool)`

GetClientIpOk returns a tuple with the ClientIp field if it's non-nil, zero value otherwise
and a boolean to check if the value has been set.

### SetClientIp

`func (o *VerifyApiKeyRequest) SetClientIp(v string)`

SetClientIp sets ClientIp field to given value.

### HasClientIp

`func (o *VerifyApiKeyRequest) HasClientIp() bool`

HasClientIp returns a boolean if a field has been set.

### GetCredential

`func (o *VerifyApiKeyRequest) GetCredential() string`

GetCredential returns the Credential field if non-nil, zero value otherwise.

### GetCredentialOk

`func (o *VerifyApiKeyRequest) GetCredentialOk() (*string, bool)`

GetCredentialOk returns a tuple with the Credential field if it's non-nil, zero value otherwise
and a boolean to check if the value has been set.

### SetCredential

`func (o *VerifyApiKeyRequest) SetCredential(v string)`

SetCredential sets Credential field to given value.

### HasCredential

`func (o *VerifyApiKeyRequest) HasCredential() bool`

HasCredential returns a boolean if a field has been set.


[[Back to Model list]](../README.md#documentation-for-models) [[Back to API list]](../README.md#documentation-for-api-endpoints) [[Back to README]](../README.md)


