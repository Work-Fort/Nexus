package peerclient

import (
	"fmt"

	"google.golang.org/protobuf/reflect/protoreflect"
)

// checkKnownEnums walks a decoded message and rejects any enum field (singular, repeated or in
// a nested message) holding a number its enum does not define: protojson with DiscardUnknown
// false still accepts undefined numeric enum values such as "profile": 99.
func checkKnownEnums(m protoreflect.Message) error {
	var err error
	m.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		err = checkEnumField(fd, v)
		return err == nil
	})
	return err
}

func checkEnumField(fd protoreflect.FieldDescriptor, v protoreflect.Value) error {
	if fd.IsMap() {
		var err error
		v.Map().Range(func(_ protoreflect.MapKey, mv protoreflect.Value) bool {
			err = checkEnumValue(fd.MapValue(), mv)
			return err == nil
		})
		return err
	}
	if fd.IsList() {
		l := v.List()
		for i := 0; i < l.Len(); i++ {
			if err := checkEnumValue(fd, l.Get(i)); err != nil {
				return err
			}
		}
		return nil
	}
	return checkEnumValue(fd, v)
}

func checkEnumValue(fd protoreflect.FieldDescriptor, v protoreflect.Value) error {
	switch fd.Kind() {
	case protoreflect.EnumKind:
		if fd.Enum().Values().ByNumber(v.Enum()) == nil {
			return fmt.Errorf("%s: %d is not a defined %s value", fd.FullName(), v.Enum(), fd.Enum().FullName())
		}
	case protoreflect.MessageKind, protoreflect.GroupKind:
		return checkKnownEnums(v.Message())
	}
	return nil
}
