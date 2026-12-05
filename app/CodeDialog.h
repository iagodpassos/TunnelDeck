#pragma once

#include "AppState.h"

#include <QDialog>
#include <QHash>
#include <QObject>
#include <QPointer>
#include <QTimer>

class QLabel;
class QLineEdit;
class QPushButton;

namespace Ui {
class Ring;
class Text;
} // namespace Ui

// Asks for the one-time code a connection waits for, until the service's
// deadline. Closing it gives the connection up.
class CodeDialog : public QDialog
{
    Q_OBJECT

public:
    // `initials` and `key` draw the connection's avatar
    CodeDialog(const QString &profileId, const QString &name, qint64 until, const QString &initials = {},
               const QString &key = {}, QWidget *parent = nullptr);

    const QString &profileId() const { return m_id; }
    qint64 until() const { return m_until; }

    // The code as typed or pasted, without spaces or dashes: whether it can
    // be one (4 to 16 letters or digits).
    static QString clean(const QString &text);
    static bool acceptable(const QString &code);

    // gives the connection up, unless the code went already
    void reject() override;

signals:
    void answered(const QString &profileId, const QString &code);
    void cancelled(const QString &profileId);

private:
    void tick();
    void paste();
    void send();

    QString m_id;
    qint64 m_until;
    bool m_sent = false;
    Ui::Text *m_left;
    Ui::Ring *m_ring;
    // how long it had when it came, for the ring
    qint64 m_total;
    QLineEdit *m_code;
    QPushButton *m_send;
    QTimer m_timer;
};

// Opens a code's window when a connection asks for one, and closes it once
// the connection is past that.
class CodePrompts : public QObject
{
    Q_OBJECT

public:
    explicit CodePrompts(QObject *parent = nullptr);
    ~CodePrompts() override;

    // the window waiting for that connection's code, if any
    CodeDialog *dialog(const QString &profileId) const;

public slots:
    void setState(const AppState &state);
    void present(const QString &profileId);

signals:
    void answered(const QString &profileId, const QString &code);
    void cancelled(const QString &profileId);

private:
    void close(const QString &profileId);

    QHash<QString, QPointer<CodeDialog>> m_dialogs;
};
