package gui

import (
	"fmt"
	"strings"

	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"
)

func vehicleSignatureStatus() *widget.Button {
	state.mu.Lock()
	results := state.registration
	state.mu.Unlock()
	valid := true
	var lines []string
	for i, result := range results {
		status := t("crypto.matches")
		if result.Err != nil {
			valid = false
			status = t("crypto.unverified") + ": " + result.Err.Error()
		}
		chain := t("crypto.chainUnknown")
		if result.ChainVerified {
			chain = t("crypto.chainVerified")
		} else {
			valid = false
		}
		lines = append(lines, fmt.Sprintf("%c — %s · %s", 'A'+i, status, chain))
	}
	lines = append(lines, t("crypto.vehicleScope"))
	summary := t("crypto.matches")
	if !valid {
		summary = t("crypto.unverified")
	}
	button := widget.NewButton(summary, func() {
		dialog.ShowInformation(summary, strings.Join(lines, "\n"), state.window)
	})
	button.Importance = widget.LowImportance
	if !valid {
		button.Importance = widget.DangerImportance
	}
	return button
}
