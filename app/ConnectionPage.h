#pragma once

#include "Activity.h"
#include "AppState.h"

#include <QPointer>
#include <QWidget>

class CodeEntry;
class LogView;
class QStackedWidget;
class QVBoxLayout;
class Tile;

namespace Ui {
class Avatar;
class Button;
class Card;
class Chip;
class FlowLayout;
class IconButton;
class Pill;
class Ring;
class Segmented;
class Text;
} // namespace Ui

// One connection, in full: where it stands, what it put in place, what
// happened to it, its log and its configuration.
class ConnectionPage : public QWidget
{
    Q_OBJECT

public:
    enum Tab { Overview, Routes, Log, Configuration };

    // `configuration`: what the Configuration tab shows
    explicit ConnectionPage(QWidget *configuration = nullptr, QWidget *parent = nullptr);

    // `now` in seconds since the epoch
    void setRow(const ConnectionRow &row, const AppState &state, const QList<Activity::Event> &events, qint64 now);
    const ConnectionRow &row() const { return m_row; }
    void showTab(Tab tab);
    Tab tab() const;
    // the one-time code's field, when the connection waits for one
    CodeEntry *codeEntry() const { return m_code; }
    void focusCode();
    // The sign-in's page, in place of the tabs while that connection is
    // shown. It goes when the sign-in is over.
    void setSignIn(const QString &profileId, QWidget *view);
    bool showsSignIn() const;

signals:
    void connectRequested(const QString &profileId);
    void disconnectRequested(const QString &profileId);
    void codeAnswered(const QString &profileId, const QString &code);
    void signInRequested(const QString &profileId);
    void signInCancelled(const QString &profileId);
    // no more attempts to connect it again in its hours
    void keepUpStopped(const QString &profileId);
    void tabChanged(ConnectionPage::Tab tab);

public:
    // for the tests
    Ui::Chip *keepUpChip() const { return m_keepUp; }
    Ui::Button *stopKeepUpButton() const { return m_stopKeepUp; }
    QString noteTitle() const;
    QString noteText() const;

private:
    void fillHero(const AppState &state, qint64 now);
    void fillNote(qint64 now);
    void fillTiles(qint64 now);
    void fillOverview(const QList<Activity::Event> &events);
    void fillRoutes();
    void act(bool main);
    // the sign-in, or the tabs
    void placeSignIn();
    void showMore();

    ConnectionRow m_row;
    QString m_mainAction;
    QString m_secondAction;

    Ui::Card *m_hero;
    Ui::Avatar *m_avatar;
    Ui::Text *m_name;
    Ui::Pill *m_pill;
    Ui::Chip *m_stack;
    Ui::Chip *m_primary;
    Ui::Chip *m_keepUp;
    Ui::Button *m_main;
    Ui::Button *m_second;
    Ui::IconButton *m_more;

    Ui::Card *m_note;
    Ui::Ring *m_ring;
    Ui::Text *m_noteTitle;
    Ui::Text *m_noteText;
    Ui::Text *m_number;
    CodeEntry *m_code;
    Ui::Button *m_stopKeepUp;

    QWidget *m_tiles;
    Tile *m_uptime;
    Tile *m_iface;
    Tile *m_routes;
    Tile *m_dns;

    Ui::Segmented *m_tabs;
    QStackedWidget *m_pages;

    // overview
    Ui::FlowLayout *m_routeChips;
    QStringList m_routesShown;
    Ui::Button *m_allRoutes;
    Ui::Text *m_noRoutes;
    Ui::Text *m_domains;
    Ui::Text *m_servers;
    Ui::Text *m_scope;
    QVBoxLayout *m_timeline;
    QList<Activity::Event> m_eventsShown;
    Ui::Text *m_offered;
    Ui::Text *m_dropped;

    // routes
    Ui::FlowLayout *m_installed;
    Ui::FlowLayout *m_leftOut;
    Ui::Text *m_installedTitle;
    Ui::Text *m_leftOutTitle;
    Ui::Text *m_routesNote;
    QStringList m_installedShown;
    QStringList m_leftOutShown;

    LogView *m_log;

    QWidget *m_signIn;
    QVBoxLayout *m_signInLayout;
    QPointer<QWidget> m_signInView;
    QString m_signInId;
};
