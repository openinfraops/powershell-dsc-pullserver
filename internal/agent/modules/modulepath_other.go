//go:build !windows

package modules

func readLocations() (locations, error) { return locations{}, errNotWindows }
