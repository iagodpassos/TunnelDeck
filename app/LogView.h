#pragma once

#include <QDateTime>
#include <QTimer>
#include <QWidget>

class QPlainTextEdit;
class LogColors;

namespace Ui {
class Text;
class Button;
} // namespace Ui

// The end of a connection's log, as the service writes it, kept up to date
// while it is on screen.
class LogView : public QWidget
{
    Q_OBJECT

public:
    explicit LogView(QWidget *parent = nullptr);

    // empty for none
    void setProfile(const QString &id);
    const QString &profile() const { return m_id; }

    // Where the service writes the log of a profile's connection.
    static QString pathFor(const QString &id);
    // How much of its end is shown.
    static constexpr qint64 Tail = 256 * 1024;

protected:
    void showEvent(QShowEvent *event) override;
    void hideEvent(QHideEvent *event) override;
    void changeEvent(QEvent *event) override;

private:
    void reload(bool force = false);
    void reveal();

    QString m_id;
    Ui::Text *m_where;
    Ui::Button *m_copy;
    Ui::Button *m_reveal;
    QPlainTextEdit *m_text;
    LogColors *m_colors;
    QTimer m_timer;
    qint64 m_size = -1;
    QDateTime m_modified;
};
