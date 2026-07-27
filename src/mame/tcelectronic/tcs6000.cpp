// license:BSD-3-Clause
// copyright-holders:
/***************************************************************************

    TC Electronic System 6000 / M6000 -- carte CPU H8 (M5100)

    Reverse engineering du BIOS "H8 Main", extrait de M6bv20.ins.
    Schema de reference : cpu-m5100-3a2.pdf

    ---------------------------------------------------------------------
    CPU
    ---------------------------------------------------------------------

    Hitachi H8/3003 (HD6413003), H8/300H, ROMless, mode avance uniquement
    (le mode normal 64 Ko n'existe pas sur cette declinaison), donc
    adressage 24 bits et vecteurs d'exception sur 4 octets.

    On instancie H83003, frere quasi identique, faute de device h83003 dans
    MAME. Les registres que le 3002 ne couvre pas sont declares depuis la
    carte du driver : MAME installe la carte interne du CPU par-dessus
    celle du driver, donc il n'y a pas de conflit.

    Deux ecarts 3002 / 3003 identifies a ce jour :

      1. Le 3003 possede un PORT C, absent du 3002. Ses registres se
         placent exactement dans les trous laisses par la carte du 3002 :
             0xFFFFD4  PBDDR   (h83003)
             0xFFFFD5  PCDDR   <-- ajoute ici
             0xFFFFD6  PBDR    (h83003)
             0xFFFFD7  PCDR    <-- ajoute ici
         Le firmware s'en sert intensivement en lecture-modification-
         ecriture (bset / bclr). Sans ces handlers, un fourre-tout qui
         renvoie 0xFF perd chaque bit efface a l'operation suivante et
         l'etat du port est corrompu des l'init.

      2. Le controleur de bus (ABWCR / ASTCR / WCRH / WCRL) en
         0xFFFFEC-0xFFFFEF n'est pas modelise par h83003.

    MODE MCU : mode 4, etabli par les DIP par defaut du schema :
      sw1E OFF -> 5V sur MD2         -> MD2 = 1
      sw1F OFF -> MD0/MD1 a la masse -> MD0/MD1 = 0
      MD2:MD1:MD0 = 100b = mode 4 (16 Mo, bus initial 16 bits)
    Le firmware lit MDCR en 0xFFFFF1, masque avec 0x07 et compare a 3 pour
    choisir quelle valeur d'ABWCR ecrire. Il faut donc renvoyer 4, sinon il
    prend la branche mode 3 et configure le bus a l'envers.

    ---------------------------------------------------------------------
    CARTE MEMOIRE
    ---------------------------------------------------------------------

    En mode avance 16 Mo, le H8/300H divise l'espace en 8 aires de 2 Mo et
    CSn correspond a l'aire n. Le decodage du schema donne :

      aire 0  CS0  0x000000  BOOT_CS  -> FLASH_CS via DIP 1  (ROM boot)
                                      -> FPGA PCM_BUS_CS via DIP 3 (CARD boot)
      aire 1  CS1  0x200000  SRAM_CS  -> SRAM via un MAX693 (donc NVRAM)
      aire 2  CS2  0x400000  PCM-MEM  -> PCMCIA_MEM_CS via DIP 2 (ROM boot)
                                      -> FLASH_CS via DIP 4      (CARD boot)
      aire 3  CS3  0x600000  PCM-REG  -> PCMCIA_REG_CS
      aire 4  CS4  0x800000  BUS_CS   -> FPGA BUS_CS
      aire 5  CS5  0xA00000  FD_CS    -> controleur de disquette
      aire 6  CS6  0xC00000  OPT_CS   -> connecteur du PCB, non peuple sur
                                         la machine de reference
      aire 7  CS7  0xE00000  non route

    Le croisement DIP 2 / DIP 4 est le mecanisme central : boot_cs et
    pcmcia_mem_cs echangent leurs destinations. En CARD boot la carte
    PCMCIA est en 0x000000 et la flash en 0x400000 -- ce que le burn-boot
    confirme, il reference 0x400000 neuf fois alors que le BIOS jamais.
    Configuration modelisee ici : ROM boot (DIP ON ON OFF OFF OFF OFF ON ON).

    ---------------------------------------------------------------------
    RELEVES D'EXECUTION
    ---------------------------------------------------------------------

    Confirmations apportees par le firmware lui-meme :
      ABWCR = 0xFC   -> aires 0 et 1 en 16 bits, le reste en 8 bits.
                        Colle au 28F800 (x16) et aux deux SRAM octet
                        (paire sur D8-D15, impaire sur D0-D7).
      ASTCR = 0xFD   -> seule l'aire 1 en acces 2 etats (SRAM rapide).
      SP    = 0x240000 -> sommet de la SRAM en 0x23FFFF, soit 256 Ko.

    Plus tard dans le boot, le firmware reecrit ABWCR = 0xBC : le bit 6
    passe a zero, donc il active l'acces 16 bits sur l'aire 6 avant d'y
    lire quatre octets en boucle (PC = 0x8CDC). On ne configure pas un bus
    16 bits pour un connecteur vide : l'hypothese de travail est que
    OPT_CS porte la carte reseau, et que ces quatre octets sont un
    autoselect de sa flash -- cf. la chaine "Ethernet Flash Size %i Kb
    Type %04x:%04x", soit deux valeurs 16 bits. Le fourre-tout renvoyant
    0xFF, la boucle ne converge pas ; c'est le point de blocage actuel.

    Sonde de la flash : elle tourne depuis la SRAM (PC = 0x22019E,
    0x220092), le firmware ayant recopie ses routines en RAM avant de
    passer le composant en mode commande. Elle teste les deux familles,
    Intel (0xFF puis 0x90 a l'offset 0) puis AMD/Fujitsu (deverrouillage
    0xAAAA / 0x5554, autoselect 0x90, reset 0xF0) -- les quatre familles
    des chaines du BIOS.

    Controleur de disquette : cablage PC confirme. Ecriture de 0x0C en
    +0x02 (registre de sortie numerique : moteur arrete, reset relache,
    interruptions autorisees) puis sondage repete de +0x04 (registre de
    statut principal). Un device de la famille upd765 en 0xA00000 devrait
    convenir.

    Sortie serie : fonctionnelle. Le firmware emet "BOOT Ver 2.0 loading"
    (chaine "BOOT Ver. %s loading" en 0x1D53A) apres avoir passe son
    auto-verification de somme.

    ---------------------------------------------------------------------
    A FAIRE
    ---------------------------------------------------------------------

    - Aire 6 : decider s'il faut simuler une absence de carte reseau (le
      BIOS gere le cas, cf. "No Ethernet Card or Boot software") ou lui
      repondre un identifiant plausible. Depend de la condition de sortie
      de la boucle en 0x8CDC.
    - Controleur de disquette : instancier un upd765 en 0xA00000.
    - Ports paralleles. Le firmware teste le port A bit 1 en 0x148 et
      memorise le resultat en SRAM ; le meme test existe dans le
      burn-boot avec une autre variable, donc c'est structurel. Pour la
      syntaxe des callbacks de port du device h8, prendre modele sur un
      driver existant :  grep -rl "H83003\|H83006\|H83048" src/mame/
    - SCI0 vers un rs232_port + null_modem, pour capturer proprement la
      sortie du DIN 7 / JP3 dans un fichier.

    Watchpoints utiles (console du debugger, nombres en hexadecimal) :
      -- sortie serie (TDR0)
         wpset ffffb3,1,w,1,{printf "%c",wpdata; g}
      -- moment ou la SCI est armee (SCR0)
         wpset ffffb2,1,w
      -- ecriture de l'IP par defaut (0xC0A801F9 = 192.168.1.249) dans la
         NVRAM au premier boot, ce qui localise le bloc de configuration
         wpset 200000,40000,w,wpdata==0xc0,{printf "IP defaut en %08X (PC=%08X)\n",wpaddr,pc; g}

***************************************************************************/

#include "emu.h"

#include "cpu/h8/h83003.h"
#include "machine/nvram.h"

namespace {

class tcs6000_state : public driver_device
{
public:
	tcs6000_state(const machine_config &mconfig, device_type type, const char *tag)
		: driver_device(mconfig, type, tag)
		, m_maincpu(*this, "maincpu")
		, m_nvram(*this, "nvram")
		, m_dsw(*this, "DSW")
	{ }

	void tcs6000(machine_config &config);

protected:
	virtual void machine_start() override ATTR_COLD;

private:
	required_device<h83003_device> m_maincpu;
	required_device<nvram_device> m_nvram;
	required_ioport m_dsw;

	void mem_map(address_map &map) ATTR_COLD;

	// Journalisation par aire : le log nomme le composant au lieu de
	// cracher une adresse brute, ce qui rend une centaine de lignes
	// lisible d'un coup d'oeil.
	template <int Area> uint8_t area_r(offs_t offset);
	template <int Area> void area_w(offs_t offset, uint8_t data);

	// Controleur de bus : ABWCR / ASTCR / WCRH / WCRL, absents de la carte
	// interne de h83003. Les temps de bus n'ont aucun effet en emulation,
	// on retient juste la valeur pour que la relecture soit coherente.
	uint8_t bsc_r(offs_t offset);
	void bsc_w(offs_t offset, uint8_t data);

	// Port C, present sur le 3003 mais pas sur le 3002.
	uint8_t pcddr_r();
	void pcddr_w(uint8_t data);
	uint8_t pcdr_r();
	void pcdr_w(uint8_t data);

	// MDCR : les broches de mode sont cablees en dur par les DIP 5 et 6.
	uint8_t mdcr_r() { return 0x04; }   // mode 4

	static char const *const AREA_NAMES[8];

	uint8_t m_bsc[4] = { 0xff, 0xff, 0xff, 0xff };
	uint8_t m_pcddr = 0x00;
	uint8_t m_pcdr = 0x00;
};

char const *const tcs6000_state::AREA_NAMES[8] = {
	"aire0/CS0 BOOT_CS (flash)",
	"aire1/CS1 SRAM_CS (nvram)",
	"aire2/CS2 PCM-MEM (pcmcia)",
	"aire3/CS3 PCM-REG (pcmcia)",
	"aire4/CS4 BUS_CS (fpga)",
	"aire5/CS5 FD_CS (floppy)",
	"aire6/CS6 OPT_CS (carte reseau ?)",
	"aire7/CS7 non route"
};


void tcs6000_state::machine_start()
{
	save_item(NAME(m_bsc));
	save_item(NAME(m_pcddr));
	save_item(NAME(m_pcdr));
}


template <int Area>
uint8_t tcs6000_state::area_r(offs_t offset)
{
	if (!machine().side_effects_disabled())
		logerror("%s: LECTURE  %s +0x%06X\n", machine().describe_context(), AREA_NAMES[Area], offset);
	return 0xff;
}

template <int Area>
void tcs6000_state::area_w(offs_t offset, uint8_t data)
{
	logerror("%s: ECRITURE %s +0x%06X = 0x%02X\n", machine().describe_context(), AREA_NAMES[Area], offset, data);
}

uint8_t tcs6000_state::bsc_r(offs_t offset)
{
	return m_bsc[offset];
}

void tcs6000_state::bsc_w(offs_t offset, uint8_t data)
{
	static char const *const names[4] = { "ABWCR", "ASTCR", "WCRH", "WCRL" };
	m_bsc[offset] = data;
	logerror("%s: %s = 0x%02X\n", machine().describe_context(), names[offset], data);
}

// Sur les ports du H8, les registres de direction sont en ecriture seule et
// relisent 0xFF : c'est ce que fait h8_port_device::ff_r. On reproduit ce
// comportement pour rester coherent avec les autres ports.
uint8_t tcs6000_state::pcddr_r()
{
	return 0xff;
}

void tcs6000_state::pcddr_w(uint8_t data)
{
	m_pcddr = data;
	logerror("%s: PCDDR = 0x%02X\n", machine().describe_context(), data);
}

// Le registre de donnees, lui, doit relire ce qui a ete ecrit, sinon les
// sequences bset / bclr du firmware perdent les bits precedents.
uint8_t tcs6000_state::pcdr_r()
{
	return m_pcdr;
}

void tcs6000_state::pcdr_w(uint8_t data)
{
	m_pcdr = data;
	logerror("%s: PCDR = 0x%02X\n", machine().describe_context(), data);
}


void tcs6000_state::mem_map(address_map &map)
{
	// Doit rester la PREMIERE entree. Dans une address_map MAME les entrees
	// suivantes ont priorite, donc chaque declaration plus bas remplace ce
	// fourre-tout sur sa plage.
	map(0x000000, 0xffffff).rw(FUNC(tcs6000_state::area_r<7>), FUNC(tcs6000_state::area_w<7>));

	// --- aire 0 : 28F800, 1 Mo (ROM boot) -------------------------------
	// Les ecritures sont journalisees et non ignorees : dans une fenetre de
	// flash, une ecriture est une sequence de commande.
	map(0x000000, 0x0fffff).rom().region("flash", 0).w(FUNC(tcs6000_state::area_w<0>));
	map(0x100000, 0x1fffff).rw(FUNC(tcs6000_state::area_r<0>), FUNC(tcs6000_state::area_w<0>));

	// --- aire 1 : SRAM sauvegardee par pile, 256 Ko ---------------------
	map(0x200000, 0x23ffff).ram().share("nvram");
	map(0x240000, 0x3fffff).rw(FUNC(tcs6000_state::area_r<1>), FUNC(tcs6000_state::area_w<1>));

	// --- aires 2 a 6 ----------------------------------------------------
	map(0x400000, 0x5fffff).rw(FUNC(tcs6000_state::area_r<2>), FUNC(tcs6000_state::area_w<2>));
	map(0x600000, 0x7fffff).rw(FUNC(tcs6000_state::area_r<3>), FUNC(tcs6000_state::area_w<3>));
	map(0x800000, 0x9fffff).rw(FUNC(tcs6000_state::area_r<4>), FUNC(tcs6000_state::area_w<4>));
	map(0xa00000, 0xbfffff).rw(FUNC(tcs6000_state::area_r<5>), FUNC(tcs6000_state::area_w<5>));
	map(0xc00000, 0xdfffff).rw(FUNC(tcs6000_state::area_r<6>), FUNC(tcs6000_state::area_w<6>));

	// dans mem_map(), apres la ligne de l'aire 5
	map(0xa00004, 0xa00004).lr8(NAME([] () { return 0x80; }));   // MSR : pret, en attente de commande

	// --- aire 7 : rien de route, sauf le bloc interne au CPU en haut ----
	// RAM interne sous la fenetre declaree par h83003 (0xFFFD10-0xFFFF0F).
	// L'etendue exacte du 3003 reste a confirmer dans le hardware manual ;
	// on ouvre large, si le firmware n'y touche pas ca ne coute rien.
	map(0xffef10, 0xfffd0f).ram();

	// --- registres on-chip absents de la carte h83003 -------------------
	map(0xffffd5, 0xffffd5).rw(FUNC(tcs6000_state::pcddr_r), FUNC(tcs6000_state::pcddr_w));
	map(0xffffd7, 0xffffd7).rw(FUNC(tcs6000_state::pcdr_r), FUNC(tcs6000_state::pcdr_w));
	map(0xffffec, 0xffffef).rw(FUNC(tcs6000_state::bsc_r), FUNC(tcs6000_state::bsc_w));
	map(0xfffff1, 0xfffff1).r(FUNC(tcs6000_state::mdcr_r));
}


static INPUT_PORTS_START( tcs6000 )
	// DIP interne SW1 d'apres le schema. Position relevee sur la machine :
	// ON ON OFF OFF OFF OFF ON ON, soit ROM boot.
	//
	// Ces switches ne sont pas encore cables dans le driver : ils servent
	// pour l'instant de documentation executable.
	//
	// Les positions 5 et 6 sont absentes volontairement : elles ne sont pas
	// des entrees logicielles mais cablent MD0/MD1/MD2, donc elles sont
	// refletees par mdcr_r() et non par un port.
	PORT_START("DSW")
	PORT_DIPNAME( 0x01, 0x01, "1: BOOT_CS -> FLASH_CS (ROM boot)" )         PORT_DIPLOCATION("SW1:1")
	PORT_DIPSETTING(    0x00, DEF_STR( Off ) )
	PORT_DIPSETTING(    0x01, DEF_STR( On ) )
	PORT_DIPNAME( 0x02, 0x02, "2: PCM-MEM -> PCMCIA_MEM_CS" )               PORT_DIPLOCATION("SW1:2")
	PORT_DIPSETTING(    0x00, DEF_STR( Off ) )
	PORT_DIPSETTING(    0x02, DEF_STR( On ) )
	PORT_DIPNAME( 0x04, 0x00, "3: BOOT_CS -> FPGA PCM_BUS_CS (CARD boot)" ) PORT_DIPLOCATION("SW1:3")
	PORT_DIPSETTING(    0x00, DEF_STR( Off ) )
	PORT_DIPSETTING(    0x04, DEF_STR( On ) )
	PORT_DIPNAME( 0x08, 0x00, "4: PCM-MEM -> FLASH_CS (CARD boot)" )        PORT_DIPLOCATION("SW1:4")
	PORT_DIPSETTING(    0x00, DEF_STR( Off ) )
	PORT_DIPSETTING(    0x08, DEF_STR( On ) )
	PORT_DIPNAME( 0x40, 0x40, "7: SRAM_CS -> SRAM" )                        PORT_DIPLOCATION("SW1:7")
	PORT_DIPSETTING(    0x00, DEF_STR( Off ) )
	PORT_DIPSETTING(    0x40, DEF_STR( On ) )
	PORT_DIPNAME( 0x80, 0x80, "8: FLASH_CS -> FLASH" )                      PORT_DIPLOCATION("SW1:8")
	PORT_DIPSETTING(    0x00, DEF_STR( Off ) )
	PORT_DIPSETTING(    0x80, DEF_STR( On ) )
INPUT_PORTS_END


void tcs6000_state::tcs6000(machine_config &config)
{
	H83003(config, m_maincpu, 16_MHz_XTAL);
	m_maincpu->set_addrmap(AS_PROGRAM, &tcs6000_state::mem_map);

	// SRAM sauvegardee par pile via le MAX693. Vierge au premier
	// demarrage : le firmware devrait detecter une signature invalide et
	// installer ses valeurs par defaut, dont l'IP 192.168.1.249.
	NVRAM(config, m_nvram, nvram_device::DEFAULT_ALL_0);
}


ROM_START( tcs6000 )
	ROM_REGION16_BE( 0x100000, "flash", ROMREGION_ERASEFF )
	ROM_LOAD( "m6bv20_bios.bin", 0x000000, 0x020000, CRC(b2f23ac6) SHA1(e79024f9fa8f6d5bca21184cb27d5252c026fe65) )
	ROM_LOAD( "s6kappl.m6k",     0x020000, 0x0b5a00, CRC(6af5907b) SHA1(35d5c71c408405fb00f99df6b8af84940a2882a3) )
ROM_END

} // anonymous namespace


COMP( 1999, tcs6000, 0, 0, tcs6000, tcs6000, tcs6000_state, empty_init, "TC Electronic", "System 6000 (carte CPU M5100)", MACHINE_NO_SOUND | MACHINE_NOT_WORKING )