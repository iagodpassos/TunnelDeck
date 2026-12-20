#pragma once

#include "AppState.h"
#include "ui/Widgets.h"

#include <QDate>
#include <QObject>
#include <QSet>
#include <QUrl>

#include <functional>
#include <optional>

// The one request TunnelDeck makes of its users: a star on GitHub. It is
// made to stay out of the way:
//
// - it is a strip in the quick panel and on the History page, never a
//   window of its own, never a notification;
// - it waits for someone who has been using the app: on a number of days,
//   for a number of connections that came up;
// - it shows only while all is quiet: nothing connecting, failing or
//   waiting for the user, the service running, nothing for Diagnostics to
//   show, the license with nothing to say;
// - an answer is final, the button and the close alike; left unanswered,
//   the strip is seen on a few days and then no more;
// - nothing reaches the network: the button hands the project's page to
//   the browser, and what is counted stays in the preferences.
//
// The Help menu has the page too, for whoever looks for it.
class StarPrompt : public QObject
{
    Q_OBJECT

public:
    static StarPrompt *instance();

    // the days of use, the connections and the days it is seen on
    static constexpr int DaysOfUse = 5;
    static constexpr int Connections = 10;
    static constexpr int DaysSeen = 3;

    static QUrl page();

    // Counts the day, the connections that came up since the last state,
    // and takes note of whether all is quiet.
    void setState(const AppState &state);
    void setFailed();

    // The strips are to show.
    bool due() const;
    // a strip came on screen: a day of its few, counted once
    void noteSeen();
    // the user answered: never again
    void finish();
    // the answer "yes", from a strip or from the Help menu
    void openPage();

    // for tests: the day it is, where the page goes, and a start from what
    // the preferences hold
    void setClock(std::function<QDate()> clock);
    void setOpener(std::function<void(const QUrl &)> opener);
    void reload();

signals:
    // due() may have changed
    void changed();

private:
    StarPrompt();
    void countDay();

    std::function<QDate()> m_clock;
    std::function<void(const QUrl &)> m_opener;
    // the connections up at the last state; none before the first
    std::optional<QSet<QString>> m_up;
    bool m_quiet = false;
    bool m_was = false;
};

// The strip itself: the request, the button to the project's page and the
// close. It hides itself while the request is not due.
class StarStrip : public Ui::Card
{
    Q_OBJECT

public:
    // `compact` for the quick panel
    explicit StarStrip(bool compact, QWidget *parent = nullptr);

    Ui::Button *button() const { return m_button; }
    Ui::IconButton *closeButton() const { return m_close; }

signals:
    // the user answered on this strip
    void answered();
    // it came or went
    void shownChanged();

protected:
    void showEvent(QShowEvent *event) override;

private:
    void follow();

    Ui::Button *m_button;
    Ui::IconButton *m_close;
};
