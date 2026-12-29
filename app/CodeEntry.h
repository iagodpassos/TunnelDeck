#pragma once

#include <QWidget>

class QLineEdit;
class QRegularExpressionValidator;

namespace Ui {
class Button;
class Text;
} // namespace Ui

// Where the one-time code a connection waits for is typed, in that
// connection's page, until the service's deadline. Paste sends it at once.
// The label over the field names where the code comes from, and under it
// go the gateway's own words, when it said any.
class CodeEntry : public QWidget
{
    Q_OBJECT

public:
    // What the gateway asks for.
    enum class Kind {
        Any,           // sent by e-mail or message, or of a token: 4 to 16 letters or digits
        Authenticator, // the digits an authenticator app shows: 6 to 8
    };

    explicit CodeEntry(QWidget *parent = nullptr);

    // What is asked now, given every second: a new request (another
    // deadline) empties the field for a new code, and one that comes after
    // a code was sent means that code was not taken. `now` in seconds since
    // the epoch; `said` is the gateway's request, in its words.
    void ask(const QString &profileId, qint64 until, qint64 now, Kind kind = Kind::Any, const QString &said = {});
    // sent, and waiting for the connection to move on
    bool sent() const { return m_sent; }
    // the code sent before this request was turned down
    bool turnedDown() const { return m_turnedDown; }
    void focusField();

    QLineEdit *field() const { return m_code; }
    Ui::Button *sendButton() const { return m_send; }
    Ui::Button *pasteButton() const { return m_paste; }
    Ui::Text *label() const { return m_label; }
    Ui::Text *said() const { return m_said; }

    // The code as typed or pasted, without spaces or dashes: whether it can
    // be one of that kind.
    static QString clean(const QString &text);
    static bool acceptable(const QString &code, Kind kind = Kind::Any);

signals:
    void answered(const QString &profileId, const QString &code);

private:
    void update();
    void paste();
    void send();

    void setKind(Kind kind);

    QString m_id;
    qint64 m_until = 0;
    Kind m_kind = Kind::Any;
    bool m_late = false;
    bool m_sent = false;
    bool m_turnedDown = false;
    QLineEdit *m_code;
    QRegularExpressionValidator *m_validator;
    Ui::Text *m_label;
    Ui::Text *m_said;
    Ui::Text *m_tip;
    Ui::Button *m_paste;
    Ui::Button *m_send;
};
