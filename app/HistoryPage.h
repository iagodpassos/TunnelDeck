#pragma once

#include "AppState.h"

#include <QDateTime>
#include <QJsonObject>
#include <QWidget>

#include <functional>

class QVBoxLayout;
class SettingsStore;
class StarStrip;

namespace Ui {
class Button;
class Card;
class Segmented;
class Switch;
class Text;
} // namespace Ui

// The history of the connections, as the service wrote it down: every time
// one came up, for how long, and how it ended, with the attempts that never
// did. By the month, to hand to whoever asks when the user was connected.
//
// A page of the main window. It asks the service again each time it is
// shown, and when a connection comes or goes while it is.
class HistoryPage : public QWidget
{
    Q_OBJECT

public:
    struct Drop
    {
        qint64 at = 0;
        // 0: it never came back
        qint64 back = 0;
        QString reason;
    };

    struct Record
    {
        QString session;
        QString profile;
        QString name;
        qint64 began = 0;
        // 0: it never came up
        qint64 connected = 0;
        // 0: it still lasts
        qint64 ended = 0;
        // "user", "dropped", "expired", "failed", "refused" or "stopped"
        QString end;
        QString detail;
        QString gateway;
        QString address;
        QString iface;
        int routes = 0;
        QList<Drop> drops;
        qint64 connectedSecs = 0;

        // with the tunnel up within from..=to, the drops left out
        qint64 upWithin(qint64 from, qint64 to, qint64 now) const;
    };

    // A month at a time, the last 90 days, or all there is.
    enum Period { Month, Days90, Everything };

    explicit HistoryPage(SettingsStore *store, QWidget *parent = nullptr);

    // asks the service for the period shown
    void reload();
    // the names, for the pictures, and whether anything came or went
    void setState(const AppState &state);
    // the moment it is, for the tests
    void setClock(std::function<QDateTime()> clock);

    Ui::Segmented *periodChoice() const { return m_period; }
    Ui::Button *earlierButton() const { return m_earlier; }
    Ui::Button *laterButton() const { return m_later; }
    Ui::Switch *attemptsSwitch() const { return m_attempts; }
    // what the period is called: "December 2026", "Last 90 days"
    QString periodText() const;
    // the range asked of the service, in seconds since the epoch
    std::pair<qint64, qint64> range() const;
    // what the top says: the time connected and how many connections
    QString totalText() const;
    // each connection's share: its name, then its time and count
    QStringList shares() const;
    // shows only that profile's, or all of them again with an empty one
    void only(const QString &profile);
    // the rows shown, newest first: the records' and, among them, what
    // happened to the history itself
    QStringList rows() const;
    // what a row says once opened: the facts, the reason and the drops
    QStringList details(int row) const;
    // what is said in place of the rows, when there are none
    QString emptyText() const;
    // shown while the history is off
    QWidget *offBanner() const;
    StarStrip *star() const { return m_star; }

signals:
    void settingsRequested();

protected:
    void showEvent(QShowEvent *event) override;

private:
    struct Mark
    {
        qint64 at = 0;
        // "recording" or "cleared"
        QString kind;
        bool enabled = false;
    };

    void fill(const QJsonObject &result);
    void render();
    void step(int months);
    QString initialsOf(const QString &name) const;
    QDateTime now() const;

    SettingsStore *m_store;
    std::function<QDateTime()> m_clock;
    int m_token = 0;
    bool m_read = false;
    QString m_error;
    QList<Record> m_records;
    QList<Mark> m_marks;
    bool m_truncated = false;
    bool m_enabled = true;
    QStringList m_names;
    // what the connections were doing when it was last read
    QString m_seen;
    // the first day of the month shown
    QDate m_month;
    QString m_only;
    int m_limit = 0;
    // what is shown, in words
    QStringList m_rowTexts;
    QList<QStringList> m_rowDetails;
    QStringList m_shareTexts;

    Ui::Segmented *m_period;
    QWidget *m_monthRow;
    Ui::Button *m_earlier;
    Ui::Button *m_later;
    Ui::Text *m_monthName;
    Ui::Switch *m_attempts;
    Ui::Card *m_off;
    Ui::Card *m_summary;
    StarStrip *m_star;
    Ui::Text *m_total;
    Ui::Text *m_totalMore;
    QVBoxLayout *m_shares;
    Ui::Text *m_note;
    QVBoxLayout *m_rows;
    Ui::Text *m_empty;
    Ui::Button *m_more;
};
