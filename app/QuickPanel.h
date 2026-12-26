#pragma once

#include "AppState.h"
#include "ui/Widgets.h"

#include <QElapsedTimer>
#include <QTimer>
#include <QWidget>

#include <optional>

class QScrollArea;
class StarStrip;
class UpdateStrip;
class QVBoxLayout;

// One connection in the quick panel: who, where it stands, and the one
// thing to do about it.
class ConnectionTile : public Ui::Card
{
    Q_OBJECT

public:
    // the primary's is bigger, with its facts under its name
    explicit ConnectionTile(bool primary, QWidget *parent = nullptr);

    void set(const ConnectionRow &row, const AppState &state, qint64 now);
    const ConnectionRow &row() const { return m_row; }

    Ui::Switch *toggle() const { return m_switch; }
    Ui::Button *retry() const { return m_retry; }
    Ui::IconButton *dismiss() const { return m_dismiss; }
    Ui::Button *action() const { return m_action; }

signals:
    void connectRequested(const QString &profileId);
    void disconnectRequested(const QString &profileId);
    void codeRequested(const QString &profileId);
    void signInRequested(const QString &profileId);
    // the tile itself was clicked
    void opened(const QString &key);

private:
    bool m_primary;
    ConnectionRow m_row;
    QString m_actionKind;

    Ui::Avatar *m_avatar;
    Ui::Text *m_name;
    Ui::Text *m_line;
    Ui::Pill *m_pill = nullptr;
    Ui::Chip *m_iface = nullptr;
    Ui::Chip *m_routes = nullptr;
    Ui::Chip *m_domain = nullptr;
    QWidget *m_facts = nullptr;
    Ui::ActivityBar *m_bar;
    QWidget *m_extra;
    Ui::Ring *m_ring;
    Ui::Text *m_extraText;
    Ui::Text *m_number;
    Ui::Button *m_action;
    Ui::Switch *m_switch;
    Ui::Button *m_retry;
    Ui::IconButton *m_dismiss;
    Ui::Dot *m_dot;
};

// What the tray icon opens with a click: every connection at a glance, each
// with its switch, and what needs the user on top.
//
// It goes away when the user clicks elsewhere, like a popup. What has to wait
// for the user to come back, a one-time code, has a window of its own. It
// stays while the credentials of a connection are read, though: the window
// where 1Password asks for approval takes the click and the focus, and the
// user is back to watch the connection come up.
class QuickPanel : public QWidget
{
    Q_OBJECT

public:
    explicit QuickPanel(QWidget *parent = nullptr);
    ~QuickPanel() override;

    // Shows it by `anchor`, the tray icon, in global coordinates; a null
    // rectangle puts it by the pointer.
    void popUp(const QRect &anchor);
    // whether it just went away: the click on the tray icon that closed it
    // must not open it again
    bool justClosed() const;

    ConnectionTile *primaryTile() const { return m_primary; }
    const QList<ConnectionTile *> &tiles() const { return m_tiles; }
    StarStrip *star() const { return m_star; }
    UpdateStrip *update() const { return m_update; }

public slots:
    void setState(const AppState &state);
    void setFailed();
    // A click elsewhere, or another app in front: gone, unless credentials
    // are being read.
    void leave();
    void giveWay();

signals:
    void connectRequested(const QString &profileId);
    void disconnectRequested(const QString &profileId);
    void codeRequested(const QString &profileId);
    void signInRequested(const QString &profileId);
    // the main window, at that connection; empty: as it is
    void openRequested(const QString &key);
    void healthRequested();
    void installRequested();
    void quitRequested();
    void settingsRequested();

protected:
    void paintEvent(QPaintEvent *event) override;
    void showEvent(QShowEvent *event) override;
    void hideEvent(QHideEvent *event) override;
    void changeEvent(QEvent *event) override;
    void keyPressEvent(QKeyEvent *event) override;
    bool eventFilter(QObject *watched, QEvent *event) override;

private:
    void render();
    bool reading() const;
    void wire(ConnectionTile *tile);
    void fit();

    std::optional<AppState> m_state;
    bool m_failed = false;
    QTimer m_tick;
    QElapsedTimer m_closed;
    // since a window of the app, not this one, was closed
    QElapsedTimer m_windowClosed;
    QRect m_anchor;
    // over other apps, while it shows
    void *m_watch = nullptr;
    bool m_wasActive = false;

    Ui::Text *m_summary;
    Ui::Card *m_service;
    Ui::Text *m_serviceText;
    Ui::Button *m_serviceButton;
    ConnectionTile *m_primary;
    QWidget *m_sectionHeader;
    Ui::Text *m_sectionCount;
    QScrollArea *m_scroll;
    QWidget *m_rowsBox;
    QVBoxLayout *m_rows;
    QList<ConnectionTile *> m_tiles;
    QStringList m_keys;
    Ui::Card *m_leftovers;
    Ui::Text *m_leftoversTitle;
    Ui::Text *m_leftoversText;
    StarStrip *m_star;
    UpdateStrip *m_update;
    QWidget *m_footer;
};
