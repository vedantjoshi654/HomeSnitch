//go:build !linux && !windows

package intercept

import "errors"

func ipForwardEnabled() (bool, error) { return false, errors.New("unsupported platform") }
func populateHostInfo(*Config) error  { return errors.New("unsupported platform") }
func populateGatewayInfo(*Config) error {
	return errors.New("unsupported platform")
}
func openRawSender(string) (Sender, error) { return nil, errors.New("unsupported platform") }
