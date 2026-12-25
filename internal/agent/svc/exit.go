package svc

// exitStatus decides what the service reports to Windows when its run loop ends:
// whether the code is specific to the service, and the code. Only a requested stop
// is a clean one, whatever the loop returned (usually context.Canceled). A loop
// that ends by itself is a failure, with or without an error: a clean code would
// make Windows believe in a normal stop, and the recovery actions would not run.
func exitStatus(loopErr error, stopRequested bool) (serviceSpecific bool, code uint32) {
	if stopRequested {
		return false, 0
	}
	return true, 1
}
