#pragma once

#include "AppState.h"
#include "ui/Theme.h"

#include <QJsonArray>
#include <QJsonObject>
#include <QWidget>

#include <utility>

class QVBoxLayout;

namespace Ui {
class Button;
class Card;
class Dot;
class Text;
} // namespace Ui

// Diagnostics: the service, the programs the connections run, and
// everything that is not as it should be: what could not be read, what dead
// tunnels left behind, what a connection could not put in place.
class HealthPage : public QWidget
{
    Q_OBJECT

public:
    explicit HealthPage(QWidget *parent = nullptr);

    void setState(const AppState &state);
    void setFailed();
    // whether the service button may show
    void setInstallable(bool installable, bool installing);

    // what `profiles` need of what SettingsStore::readTools() found
    void setTools(const QJsonObject &result, const QJsonArray &profiles);
    bool toolsRead() const { return m_toolsRead; }
    void readingTools();

    // what is listed: its tone and its words
    const QList<std::pair<Theme::Tone, QString>> &items() const { return m_shown; }

    static QList<std::pair<Theme::Tone, QString>> itemsOf(const AppState &state);

signals:
    void installRequested();
    void toolsRequested();

private:
    void fillItems(const QList<std::pair<Theme::Tone, QString>> &items);

    Ui::Dot *m_serviceDot;
    Ui::Text *m_service;
    Ui::Text *m_version;
    Ui::Button *m_install;
    bool m_installable = false;
    bool m_installing = false;
    bool m_needsInstall = false;
    bool m_reopen = false;
    bool m_running = false;
    QVBoxLayout *m_items;
    Ui::Card *m_allClear;
    QList<std::pair<Theme::Tone, QString>> m_shown;
    QVBoxLayout *m_tools;
    Ui::Button *m_toolsRefresh;
    bool m_toolsRead = false;
};
