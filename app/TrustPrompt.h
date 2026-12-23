#pragma once

#include <QDialog>

namespace Ui {
class Button;
class CodeBlock;
} // namespace Ui

// Asks whether a server's certificate is to be trusted, when nothing this
// computer knows vouches for it, as with most company VPNs: a sheet on the
// window with the certificate's fingerprint, to compare with the one that
// was handed over, if any was.
class TrustPrompt : public QDialog
{
    Q_OBJECT

public:
    // `digest` is the certificate's SHA-256, in hexadecimal
    TrustPrompt(const QString &connection, const QString &digest, QWidget *parent);

    // as shown: in groups of four, on two lines
    QString fingerprint() const;
    Ui::Button *trustButton() const { return m_trust; }
    Ui::Button *refuseButton() const { return m_refuse; }

private:
    Ui::CodeBlock *m_code;
    Ui::Button *m_trust;
    Ui::Button *m_refuse;
};
