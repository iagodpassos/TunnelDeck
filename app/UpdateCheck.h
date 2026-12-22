#pragma once

#include "ui/Widgets.h"

#include <QDateTime>
#include <QJsonObject>
#include <QObject>
#include <QTimer>
#include <QUrl>

#include <functional>

// Whether a newer TunnelDeck came out. It is off until the user turns it on
// in Settings; then, once a day, the app asks GitHub for the project's latest
// release, and says so in a strip of the quick panel and of the window when
// there is one:
//
// - nothing of the user's goes with the question, and nothing is downloaded
//   or installed: the strip leads to the release's page;
// - a version the user skipped is not shown again; the next one is;
// - a check that failed says nothing, and is tried again within the hour;
// - what was found is kept, so the strip is there without a new question
//   when the app opens again, and gone once this copy is that version.
class UpdateCheck : public QObject
{
    Q_OBJECT

public:
    static UpdateCheck *instance();

    // a day between two questions, an hour after one that failed
    static constexpr int Every = 24 * 60 * 60;
    static constexpr int Again = 60 * 60;

    // Asks when a question is due, now and from then on.
    void start();

    bool enabled() const;
    void setEnabled(bool on);

    // this copy's version
    QString current() const;
    // the newest version known is newer than this copy's
    bool isNewer() const;
    // and the user did not skip it, nor turn the question off
    bool available() const;
    // the newest version known, newer than this copy's or not; empty before
    // the first answer
    QString latest() const;
    QUrl page() const;
    // when GitHub last answered; invalid when it never did
    QDateTime lastChecked() const;
    // why the last question got no answer, for people; empty when it did
    QString problem() const { return m_problem; }
    bool isChecking() const { return m_checking; }

    // The user asks, whatever the day and the setting: the answer shows in
    // Settings, and in the strips only while the setting is on.
    void checkNow();
    // Asks if a question is due.
    void tick();
    // the answer "not this one"
    void skip();
    void openPage();

    // for tests: the time it is, this copy's version, who answers the
    // question, where the page goes, and a start from what the preferences
    // hold
    using Answer = std::function<void(const QJsonObject &)>;
    void setClock(std::function<QDateTime()> clock);
    void setCurrent(const QString &version);
    void setFetcher(std::function<void(Answer)> fetcher);
    void setOpener(std::function<void(const QUrl &)> opener);
    void reload();

signals:
    // anything of the above may have changed
    void changed();

private:
    UpdateCheck();
    void ask();
    void answered(const QJsonObject &answer);

    std::function<QDateTime()> m_clock;
    std::function<void(Answer)> m_fetcher;
    std::function<void(const QUrl &)> m_opener;
    QString m_current;
    QTimer m_timer;
    bool m_checking = false;
    QString m_problem;
    // not before this, after a question that got no answer
    QDateTime m_notBefore;
    // answers to questions asked before a reload() are dropped
    int m_round = 0;
};

// The strip itself: the version, the button to its page and the close. It
// hides itself while there is nothing new.
class UpdateStrip : public Ui::Card
{
    Q_OBJECT

public:
    // `compact` for the quick panel
    explicit UpdateStrip(bool compact, QWidget *parent = nullptr);

    QString text() const { return m_text->text(); }
    Ui::Button *button() const { return m_button; }
    Ui::IconButton *closeButton() const { return m_close; }

signals:
    // it came or went
    void shownChanged();

private:
    void follow();

    Ui::Text *m_text;
    Ui::Button *m_button;
    Ui::IconButton *m_close;
};
