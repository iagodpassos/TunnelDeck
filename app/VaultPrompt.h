#pragma once

#include "SettingsStore.h"

#include <QDialog>

class QLineEdit;

namespace Ui {
class ActivityBar;
class Button;
class Field;
class Text;
} // namespace Ui

// The master password of the passwords file, on a Linux without a keyring:
// to make the file, to open it, or to give it another. A sheet on the
// window; the work is the store's, off the main thread, and the sheet
// closes only once it is done.
class VaultPrompt : public QDialog
{
    Q_OBJECT

public:
    enum class Mode { Create, Unlock, Change };

    VaultPrompt(SettingsStore *store, Mode mode, QWidget *parent);

    // true once the file is made, open or changed
    static bool ask(SettingsStore *store, Mode mode, QWidget *parent);

    Ui::Field *passwordField() const { return m_password; }
    Ui::Field *againField() const { return m_again; }
    Ui::Button *goButton() const { return m_go; }
    QString problem() const;

private:
    void go();
    void answered(int token, const QJsonObject &result);
    void showProblem(const QString &text);

    SettingsStore *m_store;
    Mode m_mode;
    int m_token = 0;
    bool m_busy = false;
    Ui::Field *m_password;
    Ui::Field *m_again = nullptr;
    Ui::Text *m_problem;
    Ui::ActivityBar *m_bar;
    Ui::Button *m_go;
    Ui::Button *m_cancel;
};
