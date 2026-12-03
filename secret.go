package google2fa

import (
	"fmt"
	"reflect"

	"go.laravel.com/crypt"
	"go.laravel.com/db"
)

// secretOf returns the secret in user's field whose column is column: a
// string, a *string, a crypt.Encrypted[string] or a *crypt.Encrypted[string].
// It returns an empty secret for a nil pointer.
func secretOf[U any](user *U, column string) (string, error) {
	t := reflect.TypeFor[U]()
	for _, field := range db.Fields(t) {
		if field.Column != column {
			continue
		}
		value := reflect.ValueOf(user).Elem().FieldByIndex(field.Index)
		if value.Kind() == reflect.Pointer {
			if value.IsNil() {
				return "", nil
			}
			value = value.Elem()
		}
		switch secret := value.Interface().(type) {
		case string:
			return secret, nil
		case crypt.Encrypted[string]:
			return secret.Value, nil
		}

		return "", fmt.Errorf("google2fa: %s's %s column is a %s, but it must be a string or a crypt.Encrypted[string]", t, column, value.Type())
	}

	return "", fmt.Errorf("google2fa: %s has no field for the %s column: add one, such as Google2FASecret *crypt.Encrypted[string] `json:\"-\" db:\"%[2]s\"`", t, column)
}
