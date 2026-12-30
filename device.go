// Copyright (c) 2015-2026 The Decred developers
// Use of this source code is governed by an ISC
// license that can be found in the LICENSE file.

package dcrairgap

import "fmt"

// Device is a signing device the exchange is held with.
type Device uint8

// Supported devices. The zero value is no device.
const (
	DevicePassport Device = iota + 1
	DeviceKeystone
)

// String returns the name a device is stored under.
func (d Device) String() string {
	switch d {
	case DevicePassport:
		return "passport"
	case DeviceKeystone:
		return "keystone"
	}
	return ""
}

// ParseDevice returns the device of a stored name.
func ParseDevice(name string) (Device, error) {
	switch name {
	case "passport":
		return DevicePassport, nil
	case "keystone":
		return DeviceKeystone, nil
	}
	return 0, fmt.Errorf("unknown signing device %q", name)
}

// Limits is what a device accepts in one request. OpReturns of zero means the
// device sets no limit of its own.
type Limits struct {
	Inputs      int
	Outputs     int
	RequestSize int
	MessageSize int
	OpReturns   int
}

// Limits of the Keystone Decred firmware.
const (
	keystoneMaxInputs      = 32
	keystoneMaxOutputs     = 32
	keystoneMaxRequestSize = 16 << 10
	keystoneMaxMessageSize = 2048
	keystoneMaxOpReturns   = 4
)

// Limits returns what the device accepts.
func (d Device) Limits() Limits {
	if d == DeviceKeystone {
		return Limits{
			Inputs:      keystoneMaxInputs,
			Outputs:     keystoneMaxOutputs,
			RequestSize: keystoneMaxRequestSize,
			MessageSize: keystoneMaxMessageSize,
			OpReturns:   keystoneMaxOpReturns,
		}
	}
	return Limits{
		Inputs:      DeviceMaxInputs,
		Outputs:     DeviceMaxOutputs,
		RequestSize: MaxRequestSize,
		MessageSize: MaxMessageSize,
	}
}

// HasBalance reports whether the device shows a balance sent to it.
func (d Device) HasBalance() bool { return d == DevicePassport }

// HasFiles reports whether the device exchanges files besides codes.
func (d Device) HasFiles() bool { return d == DevicePassport }

// known reports whether d is a supported device.
func (d Device) known() bool { return d == DevicePassport || d == DeviceKeystone }
