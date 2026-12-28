package peerclient

import (
	"google.golang.org/protobuf/reflect/protoreflect"

	"github.com/Work-Fort/Nexus/scheduler/internal/infra/isowire"
)

// checkKnownEnums rejects any enum field holding a number its enum does not define.
func checkKnownEnums(m protoreflect.Message) error { return isowire.CheckKnownEnums(m) }
