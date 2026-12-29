package gui

import (
	"strings"

	"fyne.io/fyne/v2/dialog"
	"fyne.io/fyne/v2/widget"
	"github.com/ubavic/bas-celik/v2/card"
)

// A refresh can rebuild the document while the card session lock is held.
type medicalCheck struct {
	result card.MedicalCrypto
	err    error
}

func (check *medicalCheck) status() *widget.Button {
	matches, checkErr := check.result.Matches, check.err
	valid := true
	var lines []string
	for i, label := range []string{t("crypto.documentData"), t("crypto.fixedData"), t("crypto.variableData"), t("crypto.adminData")} {
		status := t("crypto.unverified")
		if matches[i] {
			status = t("crypto.matches")
		} else {
			valid = false
		}
		lines = append(lines, label+" — "+status)
	}
	lines = append(lines, t("crypto.medicalScope"))
	if checkErr != nil {
		valid = false
		lines = append(lines, checkErr.Error())
	}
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
