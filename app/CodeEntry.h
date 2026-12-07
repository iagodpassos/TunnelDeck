#pragma once

#include <QWidget>

class QLineEdit;

namespace Ui {
class Button;
class Text;
} // namespace Ui

// Where the one-time code a connection waits for is typed, in that
// connection's page, until the service's deadline. Paste sends it at once.
class CodeEntry : public QWidget
{
    Q_OBJECT

public:
    explicit CodeEntry(QWidget *parent = nullptr);

    // What is asked now, given every second: a new request (another
    // deadline) empties the field for a new code. `now` in seconds since the
    // epoch.
    void ask(const QString &profileId, qint64 until, qint64 now);
    // sent, and waiting for the connection to move on
    bool sent() const { return m_sent; }
    void focusField();

    QLineEdit *field() const { return m_code; }
    Ui::Button *sendButton() const { return m_send; }
    Ui::Button *pasteButton() const { return m_paste; }

    // The code as typed or pasted, without spaces or dashes: whether it can
    // be one (4 to 16 letters or digits).
    static QString clean(const QString &text);
    static bool acceptable(const QString &code);

signals:
    void answered(const QString &profileId, const QString &code);

private:
    void update();
    void paste();
    void send();

    QString m_id;
    qint64 m_until = 0;
    bool m_late = false;
    bool m_sent = false;
    QLineEdit *m_code;
    Ui::Button *m_paste;
    Ui::Button *m_send;
};
