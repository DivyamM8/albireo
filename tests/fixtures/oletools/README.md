# Benign Office test files from oletools

These files come unchanged from the [oletools](https://github.com/decalage2/oletools) project's
`tests/test-data` folder, at commit `ec10260989dbc48b9109e3d05d22beee19cf2333`. They are
covered by oletools' BSD license (`LICENSE.md`, copyright Philippe Lagadec).

All of them were checked before they were added here. The macros are harmless:

| File | SHA-256 | Contents |
|---|---|---|
| `sample_with_vba.ppt` | `618644f5fe56d83b13cbc0f95f944a88617ab096088fbfcc52d395ef84424ea4` | VBA: `Sub Action_Click()` → `MsgBox "The action button clicked!"` |
| `oleform-PR314.docm` | `075069f5d309eeb2b2e65387b6417fd75c7bf8de56e401468146688d82cfb40f` | VBA: empty event handlers on two user forms, and an empty `Sub a()` |
| `excel4_sample_macro.xlsm` | `3f16769b86052ad7f75261664b8433fbec5abad7025271fa95e1b08c81bfa662` | Excel 4 macro sheet: `ALERT("This is a sample Excel 4 macro")`, `HALT()` |
| `excel4_sample_macro.xls` | `97cabe9cbd3337de8f7cb66730b035fd45bb8bf843296452405532193f11a575` | The same Excel 4 macro in the older binary format |
| `harmless-clean.docx` | `9acc24ba003275ec1d2d142374de56df98a3233add32d4d941a45ff5df45f3b7` | A plain document without macros |
| `encrypted.docx` | `539e4557975be726d0fc8d7813dba5470dd703272957b4476296f976b5678900` | A password-protected document |
